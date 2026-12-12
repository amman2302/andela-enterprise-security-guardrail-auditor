"""Potential hard-coded credentials and secrets.

Works only on redaction metadata recorded by the parsers (``Resource.secret_hits``): the
secret value never reaches this check, findings or logs. Reporting is conservative:

- high confidence: value matches a credential pattern (AWS access key id, private key,
  GitHub or Slack token) -> always reported;
- medium confidence: attribute name suggests a secret (password, token, api_key...) -> reported
  only if the value is at least ``min_length`` characters and not an obvious placeholder
  (``changeme``, ``<...>``, ``xxx``...).
References such as ``var.db_password`` or ``!Ref DbPassword`` are never reported.
"""

from __future__ import annotations

from typing import Any

from auditor.adapters.checks.base import BaseCheck, Param, positive_int
from auditor.domain.evaluation import CheckOutcome, CheckResult, EvaluationContext
from auditor.domain.resource import Resource


class HardcodedSecretsCheck(BaseCheck):
    NAME = "hardcoded_secrets"
    DESCRIPTION = "Attribute appears to contain a hard-coded credential or secret."
    PARAMETERS = {
        "min_length": Param((int,), 8, positive_int, "Expected an integer between 1 and 1024."),
        "include_medium_confidence": Param((bool,), True, help="Expected true or false."),
    }

    def check_resource(
        self, resource: Resource, context: EvaluationContext, params: dict[str, Any]
    ) -> CheckResult | None:
        reported = [
            h
            for h in resource.secret_hits
            if h.confidence == "high"
            or (
                params["include_medium_confidence"]
                and h.confidence == "medium"
                and not h.placeholder
                and h.value_length >= params["min_length"]
            )
        ]
        if not reported:
            return None
        paths = ", ".join(sorted({h.path for h in reported}))
        detectors = ", ".join(sorted({h.kind for h in reported}))
        return CheckResult(
            CheckOutcome.FAIL,
            resource,
            f"Possible hard-coded secret in attribute(s): {paths}. The value is redacted and "
            "not stored.",
            {
                "attribute_paths": paths,
                "detectors": detectors,
                "count": len(reported),
                "confidence": "high" if any(h.confidence == "high" for h in reported) else "medium",
            },
        )
