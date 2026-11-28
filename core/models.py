from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class Node:
    identifier: str
    name: str
    kind: str
    properties: dict[str, Any] = field(default_factory=dict)
    source: str = ""


@dataclass(slots=True)
class Finding:
    category: str
    severity: str
    title: str
    principal: str
    evidence: str
    source: str = ""


@dataclass(slots=True)
class TriageReport:
    nodes: list[Node] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    source_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "summary": {
                "nodes_analyzed": len(self.nodes),
                "findings": len(self.findings),
                "by_severity": {
                    severity: sum(f.severity == severity for f in self.findings)
                    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                },
            },
            "findings": [asdict(finding) for finding in self.findings],
        }
