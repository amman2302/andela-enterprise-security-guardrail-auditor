"""CloudTrail must be declared and logging (scan-scoped absence check)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from auditor.adapters.checks.access import MISSING, as_bool, attr, is_cfn
from auditor.adapters.checks.base import BaseCheck, Param
from auditor.domain.evaluation import CheckOutcome, CheckResult, CheckScope, EvaluationContext
from auditor.domain.resource import Resource
from auditor.domain.value_objects import CloudProvider, UnresolvedValue


class CloudTrailEnabledCheck(BaseCheck):
    NAME = "cloudtrail_enabled"
    DESCRIPTION = "No CloudTrail trail is declared, or a declared trail has logging disabled."
    SCOPE = CheckScope.SCAN
    PARAMETERS = {
        "require_trail": Param(
            (bool,), True, help="Expected true or false (false = only check declared trails)."
        ),
    }

    def run(
        self, targets: Sequence[Resource], context: EvaluationContext, parameters: Mapping[str, Any]
    ) -> list[CheckResult]:
        params = self.params(parameters)
        results: list[CheckResult] = []
        aws_count = sum(1 for r in context.resources if r.provider is CloudProvider.AWS)
        if not targets:
            if params["require_trail"] and aws_count:
                results.append(
                    CheckResult(
                        CheckOutcome.FAIL,
                        None,
                        f"No CloudTrail trail is declared in the scanned files although "
                        f"{aws_count} AWS resource(s) are.",
                        {"aws_resources": aws_count, "trails": 0},
                    )
                )
            return results
        for trail in targets:
            raw = attr(trail, "enable_logging", "IsLogging")
            value = as_bool(raw)
            attribute = "IsLogging" if is_cfn(trail) else "enable_logging"
            if isinstance(value, UnresolvedValue):
                results.append(
                    CheckResult(
                        CheckOutcome.UNKNOWN, trail, f"'{attribute}' cannot be resolved statically."
                    )
                )
            elif value is False:
                results.append(
                    CheckResult(
                        CheckOutcome.FAIL,
                        trail,
                        "CloudTrail logging is disabled for this trail.",
                        {"attribute": attribute, "value": False},
                    )
                )
            elif raw is MISSING and is_cfn(trail):
                # IsLogging is required by CloudFormation; absence means logging is not enabled.
                results.append(
                    CheckResult(
                        CheckOutcome.FAIL,
                        trail,
                        "CloudTrail 'IsLogging' is not set.",
                        {"attribute": attribute, "value": None},
                    )
                )
        return results
