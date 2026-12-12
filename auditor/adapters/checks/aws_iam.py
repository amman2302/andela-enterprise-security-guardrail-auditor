"""IAM policies allowing a wildcard Action on a wildcard Resource."""

from __future__ import annotations

import json
from typing import Any

from auditor.adapters.checks.access import MISSING, as_list, attr, has_unresolved
from auditor.adapters.checks.base import BaseCheck, Param, str_list
from auditor.domain.evaluation import CheckOutcome, CheckResult, EvaluationContext
from auditor.domain.resource import Resource
from auditor.domain.value_objects import UnresolvedValue


class IamWildcardCheck(BaseCheck):
    NAME = "iam_wildcard_action_resource"
    DESCRIPTION = "Policy statement allows Action '*' (or a wildcard action) on Resource '*'."
    PARAMETERS = {
        "action_patterns": Param(
            (list,),
            ["*", "*:*"],
            str_list,
            "Expected a list of action strings treated as full wildcards.",
        ),
    }

    def check_resource(
        self, resource: Resource, context: EvaluationContext, params: dict[str, Any]
    ) -> CheckResult | None:
        document = attr(resource, "policy", "PolicyDocument")
        if document is MISSING:
            return None
        if isinstance(document, str):
            try:
                document = json.loads(document)
            except ValueError:
                return CheckResult(
                    CheckOutcome.UNKNOWN, resource, "Policy document is not valid JSON."
                )
        if isinstance(document, UnresolvedValue) or not isinstance(document, dict):
            return CheckResult(
                CheckOutcome.UNKNOWN,
                resource,
                "Policy document cannot be resolved statically "
                "(e.g. jsonencode() or a data source).",
            )
        wildcards = set(params["action_patterns"])
        undecided = False
        for index, stmt in enumerate(as_list(document.get("Statement"))):
            if not isinstance(stmt, dict) or stmt.get("Effect", "Allow") != "Allow":
                continue
            actions, resources = as_list(stmt.get("Action")), as_list(stmt.get("Resource"))
            if has_unresolved(actions) or has_unresolved(resources):
                undecided = True
                continue
            action = next((a for a in actions if a in wildcards), None)
            if action is not None and "*" in resources:
                sid = stmt.get("Sid")
                return CheckResult(
                    CheckOutcome.FAIL,
                    resource,
                    f"Statement {index} allows Action '{action}' on Resource '*'.",
                    {
                        "statement_index": index,
                        "sid": sid if isinstance(sid, str) else None,
                        "action": action,
                        "resource": "*",
                    },
                )
        if undecided:
            return CheckResult(
                CheckOutcome.UNKNOWN,
                resource,
                "Some statements use values that cannot be resolved statically.",
            )
        return None
