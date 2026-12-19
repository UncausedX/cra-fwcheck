from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str
    file: str
    line: int | None
    evidence: str
    fix: str
    cra_ref: str
    en18031_ref: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Component:
    name: str
    version: str
    purl: str
    source: str


@dataclass
class ScanResult:
    root: Path
    project_types: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    files_scanned: int = 0

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_RANK[f.severity], f.rule_id, f.file, f.line or 0))

    def count(self, sev: str) -> int:
        return sum(1 for f in self.findings if f.severity == sev)
