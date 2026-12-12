"""ListRules use case: expose the active baseline (read-only in the MVP)."""

from __future__ import annotations

from auditor.domain.policy import Policy
from auditor.ports.outbound.repositories import PolicyRepository


class PolicyService:
    def __init__(self, policies: PolicyRepository) -> None:
        self._policies = policies

    def active_policy(self) -> Policy:
        return self._policies.load_policy()
