"""Policy engine: validates rules against the check registry and evaluates resources.

Provider-agnostic by construction: the engine filters targets with ``Rule.applies_to``
(provider/resource_type data), delegates all judgement to the registered check, and maps
results to findings. It never executes fixes and never touches files.
"""

from __future__ import annotations

from collections.abc import Sequence

from auditor.application.check_registry import CheckRegistry
from auditor.domain.errors import PolicyValidationError
from auditor.domain.evaluation import (
    CheckOutcome,
    CheckScope,
    EvaluationContext,
    EvaluationResult,
    UnknownResult,
)
from auditor.domain.finding import SCAN_SCOPE, Finding
from auditor.domain.policy import Policy
from auditor.domain.resource import Resource
from auditor.ports.outbound.system import Clock


class PolicyEngine:
    """Implements ``EvaluatePolicyUseCase``."""

    def __init__(self, registry: CheckRegistry, clock: Clock) -> None:
        self._registry = registry
        self._clock = clock

    def validate(self, policy: Policy) -> list[str]:
        """Check every enabled rule's check exists and accepts its parameters.

        Returns warnings for disabled rules that reference unknown checks.

        Raises:
            PolicyValidationError: listing every problem found, one per line.
        """
        problems: list[str] = []
        warnings: list[str] = []
        for rule in policy.rules:
            check = self._registry.get(rule.check.name)
            if check is None:
                message = (
                    f"Rule {rule.rule_id}: unknown check '{rule.check.name}'. "
                    f"Available checks: {', '.join(self._registry.names())}."
                )
                (problems if rule.enabled else warnings).append(message)
                continue
            try:
                check.validate_parameters(rule.check.parameters)
            except (ValueError, TypeError) as exc:
                if rule.enabled:
                    problems.append(
                        f"Rule {rule.rule_id}: invalid parameters for '{rule.check.name}': {exc}"
                    )
                else:
                    warnings.append(f"Rule {rule.rule_id} (disabled): {exc}")
        if problems:
            raise PolicyValidationError("\n".join(problems))
        return warnings

    def evaluate(
        self, policy: Policy, resources: Sequence[Resource], *, scan_id: str
    ) -> EvaluationResult:
        warnings = self.validate(policy)
        now = self._clock.now()
        context = EvaluationContext(resources=tuple(resources))
        findings: list[Finding] = []
        unknowns: list[UnknownResult] = []
        errors: list[str] = []
        evaluated: list[str] = []
        for rule in sorted(policy.enabled_rules, key=lambda r: r.rule_id):
            check = self._registry.get(rule.check.name)
            if check is None:  # validate() guarantees this; never rely on assert (stripped by -O)
                raise RuntimeError(f"No check registered for '{rule.check.name}'.")
            targets = [r for r in context.resources if rule.applies_to(r)]
            if check.scope is CheckScope.RESOURCE and not targets:
                continue
            evaluated.append(rule.rule_id)
            try:
                results = check.run(targets, context, rule.check.parameters)
            except Exception as exc:  # noqa: BLE001 - one faulty check must not abort the scan
                errors.append(
                    f"Rule {rule.rule_id}: check '{check.name}' failed "
                    f"({type(exc).__name__}); results for this rule are incomplete."
                )
                continue
            seen: set[str] = set()
            for result in results:
                if result.outcome is CheckOutcome.UNKNOWN:
                    res = result.resource
                    unknowns.append(
                        UnknownResult(
                            rule_id=rule.rule_id,
                            resource_id=res.resource_id if res else None,
                            resource_address=res.address if res else rule.resource_type,
                            source_file=res.source_file if res else SCAN_SCOPE,
                            reason=result.message,
                        )
                    )
                    continue
                finding = Finding.from_rule(
                    scan_id=scan_id,
                    rule=rule,
                    resource=result.resource,
                    message=result.message,
                    detected_at=now,
                    evidence=result.evidence,
                )
                if finding.finding_id not in seen:  # one finding per (rule, resource)
                    seen.add(finding.finding_id)
                    findings.append(finding)
        findings.sort(
            key=lambda f: (
                -f.severity.rank,
                f.rule_id,
                f.source_file,
                f.source_line or 0,
                f.resource_name,
            )
        )
        return EvaluationResult(
            findings=tuple(findings),
            unknowns=tuple(unknowns),
            errors=tuple(errors),
            rules_evaluated=tuple(evaluated),
            rules_skipped_disabled=tuple(r.rule_id for r in policy.rules if not r.enabled),
            warnings=tuple(warnings),
        )
