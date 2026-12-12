"""Security group ingress from public CIDRs.

Collects ingress entries from the security group itself (Terraform ``ingress`` blocks,
CloudFormation ``SecurityGroupIngress``) and from stand-alone rule resources that reference it
(``aws_security_group_rule`` with ``type = "ingress"``, ``aws_vpc_security_group_ingress_rule``,
``AWS::EC2::SecurityGroupIngress``). One check serves three rules through parameters:
``ports: [22]``, ``ports: [3389]`` or ``all_ports: true``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from auditor.adapters.checks.access import (
    MISSING,
    as_int,
    as_list,
    is_cfn,
    related,
)
from auditor.adapters.checks.base import BaseCheck, Param, int_list, str_list
from auditor.domain.evaluation import CheckOutcome, CheckResult, EvaluationContext
from auditor.domain.resource import Resource
from auditor.domain.value_objects import UnresolvedValue

_ALL_PROTOCOLS = {"-1", "all"}
_ICMP = {"icmp", "1", "icmpv6", "58"}


def _port_evidence(value: Any) -> int | None:
    port = as_int(value)
    return port if isinstance(port, int) else None


@dataclass(frozen=True, slots=True)
class _Ingress:
    source: str
    protocol: Any
    from_port: Any
    to_port: Any
    cidrs: tuple[Any, ...]


def _tf_entry(source: str, entry: dict[str, Any]) -> _Ingress:
    cidrs = as_list(entry.get("cidr_blocks")) + as_list(entry.get("ipv6_cidr_blocks"))
    cidrs += [c for c in (entry.get("cidr_ipv4"), entry.get("cidr_ipv6")) if c is not None]
    protocol = entry.get("protocol", entry.get("ip_protocol", MISSING))
    return _Ingress(
        source,
        protocol,
        entry.get("from_port", MISSING),
        entry.get("to_port", MISSING),
        tuple(cidrs),
    )


def _cfn_entry(source: str, entry: dict[str, Any]) -> _Ingress:
    cidrs = [c for c in (entry.get("CidrIp"), entry.get("CidrIpv6")) if c is not None]
    return _Ingress(
        source,
        entry.get("IpProtocol", MISSING),
        entry.get("FromPort", MISSING),
        entry.get("ToPort", MISSING),
        tuple(cidrs),
    )


def _ingress_entries(group: Resource, context: EvaluationContext) -> list[_Ingress]:
    entries: list[_Ingress] = []
    if is_cfn(group):
        for i, e in enumerate(as_list(group.attributes.get("SecurityGroupIngress"))):
            if isinstance(e, dict):
                entries.append(_cfn_entry(f"SecurityGroupIngress[{i}]", e))
        rules = [
            r
            for r in context.of_type("aws_security_group_rule")
            if r.native_type == "AWS::EC2::SecurityGroupIngress" and is_cfn(r)
        ]
        for rule in related(rules, group, ("GroupId",)):
            entries.append(_cfn_entry(rule.address, dict(rule.attributes)))
        return entries
    for i, e in enumerate(as_list(group.attributes.get("ingress"))):
        if isinstance(e, dict):
            entries.append(_tf_entry(f"ingress[{i}]", e))
    rules = [
        r
        for r in context.of_type("aws_security_group_rule")
        if not is_cfn(r) and r.attributes.get("type") == "ingress"
    ]
    rules += [r for r in context.of_type("aws_vpc_security_group_ingress_rule") if not is_cfn(r)]
    for rule in related(rules, group, ("security_group_id",)):
        entries.append(_tf_entry(rule.address, dict(rule.attributes)))
    return entries


def _protocol(value: Any) -> str | UnresolvedValue:
    if isinstance(value, UnresolvedValue):
        return value
    return str(value).strip().lower() if value is not MISSING and value is not None else "tcp"


class SecurityGroupPublicIngressCheck(BaseCheck):
    NAME = "sg_public_ingress"
    DESCRIPTION = "Security group allows ingress from a public CIDR to sensitive or all ports."
    PARAMETERS = {
        "ports": Param((list,), [], int_list, "Expected a list of ports 0-65535."),
        "all_ports": Param((bool,), False, help="Expected true or false."),
        "public_cidrs": Param(
            (list,), ["0.0.0.0/0", "::/0"], str_list, "Expected a list of CIDR strings."
        ),
    }

    def validate_parameters(self, parameters: Any) -> None:
        super().validate_parameters(parameters)
        if not parameters.get("ports") and not parameters.get("all_ports"):
            raise ValueError("set 'ports' (e.g. [22]) or 'all_ports: true'")

    def _matches(self, e: _Ingress, params: dict[str, Any]) -> bool | None:
        protocol = _protocol(e.protocol)
        if isinstance(protocol, UnresolvedValue):
            return None
        if protocol in _ICMP:
            return False
        if protocol in _ALL_PROTOCOLS:
            return True
        lo, hi = as_int(e.from_port), as_int(e.to_port)
        if isinstance(lo, UnresolvedValue) or isinstance(hi, UnresolvedValue):
            return None
        if lo is None or hi is None:
            return None
        if params["all_ports"]:
            return lo <= 1 and hi >= 65535
        return any(lo <= p <= hi for p in params["ports"])

    def check_resource(
        self, resource: Resource, context: EvaluationContext, params: dict[str, Any]
    ) -> CheckResult | None:
        public = set(params["public_cidrs"])
        hits: list[tuple[_Ingress, str]] = []
        undecided = False
        for entry in _ingress_entries(resource, context):
            open_cidrs = [c for c in entry.cidrs if isinstance(c, str) and c in public]
            if not open_cidrs:
                undecided = undecided or any(isinstance(c, UnresolvedValue) for c in entry.cidrs)
                continue
            match = self._matches(entry, params)
            if match is None:
                undecided = True
            elif match:
                hits.append((entry, open_cidrs[0]))
        if hits:
            entry, cidr = hits[0]
            target = (
                "all ports"
                if params["all_ports"]
                else "port(s) " + ", ".join(str(p) for p in params["ports"])
            )
            return CheckResult(
                CheckOutcome.FAIL,
                resource,
                f"Ingress rule {entry.source} allows {target} from {cidr}.",
                {
                    "ingress_source": entry.source,
                    "cidr": cidr,
                    "protocol": str(_protocol(entry.protocol)),
                    "from_port": _port_evidence(entry.from_port),
                    "to_port": _port_evidence(entry.to_port),
                    "matching_rules": len(hits),
                },
            )
        if undecided:
            return CheckResult(
                CheckOutcome.UNKNOWN,
                resource,
                "Some ingress CIDRs, ports or protocols cannot be resolved statically.",
            )
        return None
