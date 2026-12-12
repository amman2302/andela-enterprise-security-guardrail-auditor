# ADR-0004: Policy-as-code: YAML rules + registered Python checks

Status: Accepted (revised for prompt 4; supersedes the operator-based design) · Date: 2026-12-12

## Context
Security teams must tune the baseline (enable/disable rules, change severity, ports, frameworks)
without code changes, and rules must be safe to load and reviewable. Real controls also need
logic that a small operator language expresses poorly: linking an `aws_s3_bucket` to a separate
`aws_s3_bucket_policy`, reading IAM policy documents, matching port ranges against CIDRs, or
judging the *absence* of a CloudTrail trail across the whole scan.

## Decision
- **Rules are data** in `rules/baseline.yaml` (`schema_version: 1`), loaded with
  `yaml.safe_load` (size-capped) and validated by strict Pydantic models in the policy adapter
  (`extra="forbid"`, uppercase severity enum, semver rule version, id pattern, no duplicates).
  Each rule: `id`, `title`, `enabled`, `severity`, `provider`, `resource_type`,
  `check: {name, parameters}`, `rationale`, `remediation`, optional `fix` (guidance, snippet,
  language), `frameworks`, `version`.
- **Checks are code** implementing `CheckPort` (`auditor/ports/outbound/checks.py`):
  `name`, `scope` (RESOURCE or SCAN), `validate_parameters`, `run`. Built-in checks live in
  `auditor/adapters/checks/` and are registered in the composition root
  (`build_check_registry`). Provider and resource knowledge lives only there.
- **The engine is generic** (`application/policy_engine.py`): validate the policy against the
  `CheckRegistry`, select targets by the rule's `provider`/`resource_type` data, call the check,
  map results to `Finding`s. A test asserts the engine contains no provider or resource names.
- Validation is strict for enabled rules (unknown check or bad parameters → `PolicyValidationError`
  naming the rule); for disabled rules it only produces warnings.
- Checks return `FAIL` or `UNKNOWN`. UNKNOWN (value is `var.x`, `!Ref`, `jsonencode(...)`) is
  reported separately and is never a finding. A check that raises is isolated: the error is
  recorded (without the exception text) and the other rules still run.
- Findings carry rule metadata (rationale, remediation, frameworks, fix guidance, rule version)
  and *safe evidence* only: scalar, size-capped, snake_case keys, never secret values. Fix
  snippets are guidance; the auditor never executes them and never writes IaC files.
- The policy digest (sha256 of the YAML) is stored with each scan for reproducibility.

## Consequences
+ Tuning the baseline is a YAML change; a new kind of control is one small, unit-tested class.
+ Cross-resource and scan-level logic is natural; the engine stays provider-agnostic.
- Checks are Python, so adding a *new check type* needs a code review and a release (by design:
  policies cannot inject code).

## Alternatives
Fixed operator DSL (previous design: safe but could not express linked resources or absence),
OPA/Rego (powerful, extra runtime and language), Checkov as a dependency (less control over the
model, evidence and secret handling).
