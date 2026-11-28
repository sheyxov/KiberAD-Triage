from __future__ import annotations

import re
from typing import Any, Iterable

from core.models import Finding, Node, TriageReport

_SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_DANGEROUS_RIGHTS = {
    "genericall",
    "genericwrite",
    "writedacl",
    "writeowner",
    "forcechangepassword",
    "addmember",
    "allextendedrights",
}


def _key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).casefold())


def _properties(node: Node) -> dict[str, Any]:
    return {_key(key): value for key, value in node.properties.items()}


def _value(properties: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = properties.get(_key(name))
        if value is not None and value != "" and value != []:
            return value
    return None


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.casefold() in {"true", "1", "yes", "enabled"}
    return bool(value)


def _display(value: Any) -> str:
    if isinstance(value, (list, tuple, set)):
        return ", ".join(map(str, value))
    if isinstance(value, dict):
        return ", ".join(f"{key}: {item}" for key, item in value.items())
    return str(value)


def _add(
    findings: list[Finding],
    category: str,
    severity: str,
    title: str,
    node: Node,
    evidence: str,
) -> None:
    findings.append(Finding(category, severity, title, node.name, evidence, node.source))


def _walk(value: Any) -> Iterable[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for nested in value.values():
            yield from _walk(nested)
    elif isinstance(value, list):
        for nested in value:
            yield from _walk(nested)


def analyze(nodes: list[Node]) -> TriageReport:
    """Identify risky configurations for defensive review; does not build attack paths."""
    findings: list[Finding] = []
    for node in nodes:
        props = _properties(node)
        enabled = _value(props, "enabled")
        is_enabled = enabled is None or _truthy(enabled)
        is_user = node.kind.casefold() == "user"
        is_computer = node.kind.casefold() == "computer"
        is_dc = _truthy(_value(props, "isdc")) or _truthy(_value(props, "domaincontroller"))

        if is_user and is_enabled and _truthy(_value(props, "hasspn")) and node.name.split("@")[0].casefold() != "krbtgt":
            severity = "HIGH"
            if _truthy(_value(props, "admincount")):
                severity = "CRITICAL"
            _add(findings, "kerberoastable", severity, "Service principal name on enabled account", node,
                 "hasspn=true; review service-account ownership, privileges, and password-management controls.")
        if is_user and is_enabled and _truthy(_value(props, "dontreqpreauth")):
            _add(findings, "as-rep", "HIGH", "Pre-authentication is not required", node,
                 "dontreqpreauth=true; review whether this legacy configuration is necessary.")

        if (is_user or is_computer) and not is_dc:
            if _truthy(_value(props, "unconstraineddelegation")):
                _add(findings, "delegation", "HIGH", "Unconstrained delegation enabled", node,
                     "unconstraineddelegation=true on a non-domain-controller object.")
            constrained = _value(props, "allowedtodelegate", "msds-allowedtodelegateto")
            if constrained:
                _add(findings, "delegation", "MEDIUM", "Constrained delegation configured", node,
                     f"Configured delegation targets: {_display(constrained)}")
            rbcd = _value(props, "msds-allowedtoactonbehalfofotheridentity", "allowedtoactonbehalfofotheridentity")
            if rbcd:
                _add(findings, "delegation", "HIGH", "Resource-based constrained delegation configured", node,
                     "A resource-based delegation descriptor is present; validate trustees and business need.")

        for acl_owner in _walk(node.properties):
            aces = acl_owner.get("Aces", acl_owner.get("aces"))
            if not isinstance(aces, list):
                continue
            replication: dict[str, set[str]] = {}
            for ace in aces:
                if not isinstance(ace, dict):
                    continue
                right = _key(ace.get("RightName", ace.get("right", "")))
                principal = str(ace.get("PrincipalName", ace.get("PrincipalSID", ace.get("principal", "Unknown principal"))))
                if right in {"getchanges", "getchangesall", "getchangesinfilteredset", "dcsync"}:
                    replication.setdefault(principal, set()).add(right)
                target_tier0 = (
                    "admincount" in {str(k).casefold() for k in acl_owner}
                    and _truthy(acl_owner.get("admincount"))
                ) or _truthy(acl_owner.get("IsTierZero", acl_owner.get("istierzero")))
                if right in _DANGEROUS_RIGHTS and target_tier0:
                    _add(findings, "acl", "HIGH", f"Sensitive right {right}", node,
                         f"ACE on a privileged/admin-protected object grants {right} to {principal}.")
            for principal, rights in replication.items():
                if "dcsync" in rights or {"getchanges", "getchangesall"}.issubset(rights):
                    _add(findings, "dcsync", "HIGH", "Replication rights require review", node,
                         f"ACE set includes replication rights for {principal}: {', '.join(sorted(rights))}.")

    # Keep output stable when several input files contain the same evidence.
    unique: dict[tuple[str, str, str, str], Finding] = {}
    for finding in findings:
        key = (finding.category, finding.principal.casefold(), finding.title, finding.evidence)
        unique.setdefault(key, finding)
    return TriageReport(nodes=nodes, findings=sorted(
        unique.values(),
        key=lambda f: (-_SEVERITY_ORDER[f.severity], f.category, f.principal.casefold()),
    ))
