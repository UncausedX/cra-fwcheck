"""Report writers: Markdown, JSON, SARIF 2.1.0, CycloneDX 1.5 SBOM, and policy templates."""

from __future__ import annotations

import json
import uuid
from datetime import date, datetime, timezone

from . import __version__
from .model import SEVERITIES, ScanResult

DISCLAIMER = ("This is an automated engineering pre-check, not a conformity assessment, legal advice, or a "
              "Notified Body certificate. Rule-to-clause mappings are indicative. The manufacturer remains "
              "responsible for the EU Declaration of Conformity.")

DEADLINES = [
    ("2025-08-01", "RED delegated act (EU) 2022/30 applies; EN 18031-1/-2/-3 harmonised standards"),
    ("2026-09-11", "CRA: manufacturers must report actively exploited vulnerabilities and severe incidents"),
    ("2027-12-11", "CRA: all essential requirements apply (CE marking for products with digital elements)"),
]


def to_markdown(res: ScanResult, cves: dict | None = None) -> str:
    fs = res.sorted_findings()
    counts = " / ".join(f"{res.count(s)} {s}" for s in SEVERITIES if res.count(s))
    lines = [
        "# cra-fwcheck report",
        "",
        f"- **Scanned:** `{res.root.name}` ({res.files_scanned} files, detected: {', '.join(res.project_types) or 'generic'})",
        f"- **Date:** {date.today().isoformat()} · cra-fwcheck {__version__}",
        f"- **Findings:** {counts or 'none'}",
        "",
        "## Key dates",
        "",
        *[f"- **{d}** — {t}" for d, t in DEADLINES],
        "",
        "## Findings",
        "",
        "| Severity | Rule | Location | Issue | Maps to |",
        "|---|---|---|---|---|",
    ]
    for f in fs:
        loc = f"`{f.file}:{f.line}`" if f.line else f"`{f.file}`"
        lines.append(f"| **{f.severity.upper()}** | `{f.rule_id}` | {loc} | {f.title} | {f.cra_ref}<br>{f.en18031_ref} |")
    lines += ["", "## Details and fixes", ""]
    for f in fs:
        lines += [f"### `{f.rule_id}` {f.title}", "", f.detail, "", f"Evidence: `{f.evidence}`", "",
                  "Suggested fix:", "", "```", f.fix, "```", ""]
    lines += ["## Software components (SBOM)", ""]
    if res.components:
        lines += ["| Component | Version | Source |", "|---|---|---|"]
        lines += [f"| `{c.name}` | {c.version} | `{c.source}` |" for c in res.components]
    else:
        lines.append("No components detected. Add an ESP-IDF `dependencies.lock` or pin PlatformIO `lib_deps`.")
    if cves:
        lines += ["", "## Candidate CVEs (keyword match, verify against your exact versions)", "",
                  "| Component | CVE | Published | CVSS | CISA KEV |", "|---|---|---|---|---|"]
        for comp, items in cves.items():
            for v in items:
                lines.append(f"| `{comp}` | {v['id']} | {v['published']} | {v['cvss']} | "
                             f"{'**YES**' if v['kev'] else 'no'} |")
    lines += ["", "---", "", f"_{DISCLAIMER}_", ""]
    return "\n".join(lines)


def to_json(res: ScanResult) -> str:
    return json.dumps({
        "tool": "cra-fwcheck", "version": __version__, "root": res.root.name,
        "project_types": res.project_types, "files_scanned": res.files_scanned,
        "summary": {s: res.count(s) for s in SEVERITIES},
        "findings": [f.to_dict() for f in res.sorted_findings()],
        "components": [c.__dict__ for c in res.components],
    }, indent=2)


def to_sarif(res: ScanResult) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules, seen = [], set()
    for f in res.findings:
        if f.rule_id not in seen:
            seen.add(f.rule_id)
            rules.append({"id": f.rule_id, "name": f.rule_id, "shortDescription": {"text": f.title},
                          "fullDescription": {"text": f.detail},
                          "help": {"text": f"{f.fix}\n\n{f.cra_ref}; {f.en18031_ref}"},
                          "properties": {"security-severity": {"critical": "9.0", "high": "7.5", "medium": "5.0",
                                                               "low": "2.0", "info": "0.0"}[f.severity]}})
    results = []
    for f in res.sorted_findings():
        loc = {"physicalLocation": {"artifactLocation": {"uri": f.file if not f.file.startswith("(") else "."}}}
        if f.line:
            loc["physicalLocation"]["region"] = {"startLine": f.line}
        results.append({"ruleId": f.rule_id, "level": level[f.severity],
                        "message": {"text": f"{f.title}. {f.detail}"}, "locations": [loc]})
    return json.dumps({"version": "2.1.0",
                       "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                       "runs": [{"tool": {"driver": {"name": "cra-fwcheck", "version": __version__,
                                                     "informationUri": "https://github.com/UncausedX/cra-fwcheck",
                                                     "rules": rules}},
                                 "results": results}]}, indent=2)


def to_cyclonedx(res: ScanResult, product: str | None = None) -> str:
    return json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "cra-fwcheck", "version": __version__}]},
            "component": {"type": "firmware", "name": product or res.root.name, "version": "unversioned"},
        },
        "components": [{"type": "library", "name": c.name, "version": c.version, "purl": c.purl,
                        "properties": [{"name": "cra-fwcheck:source", "value": c.source}]} for c in res.components],
    }, indent=2)


def security_txt(domain: str) -> str:
    exp = f"{date.today().year + 1}-12-31T23:59:59Z"
    return (f"Contact: mailto:security@{domain}\nExpires: {exp}\nPreferred-Languages: en\n"
            f"Policy: https://{domain}/security\nCanonical: https://{domain}/.well-known/security.txt\n")


def security_md(domain: str) -> str:
    return f"""# Security Policy

## Reporting a vulnerability

Please email **security@{domain}** with a description, affected product/firmware version and steps to
reproduce. Do not open public issues for security reports.

- We acknowledge reports within 5 business days.
- We aim to release a fix or mitigation within 90 days and will coordinate disclosure with you.
- Actively exploited vulnerabilities are reported to the relevant CSIRT / ENISA as required by the
  EU Cyber Resilience Act.

## Supported versions

Security updates are provided for each product for at least its expected support period
(state it here, e.g. 5 years from the date the last unit is placed on the market).
"""


def annex7_checklist(res: ScanResult, product: str | None = None) -> str:
    prod = product or res.root.name
    open_crit = res.count("critical")
    open_high = res.count("high")
    return f"""# EU CRA Annex VII — Technical Documentation Starter Checklist

- **Product:** `{prod}`
- **Generated:** {date.today().isoformat()} by cra-fwcheck {__version__}
- **Current pre-check status:** {open_crit} critical, {open_high} high open findings

> _Starter engineering checklist only — not legal advice or a conformity assessment. Confirm exact EU CRA
> (Regulation (EU) 2024/2847) Annex VII & Module A/B/C applicability for your product category._

## 1. General product description (Annex VII.1)
- [ ] Intended purpose, hardware revision, wireless interfaces (Wi-Fi/BLE/Thread/Cellular)
- [ ] Software/firmware versions affecting compliance & user instructions (Annex II)
- [ ] Product classification confirmed: Default (Module A self-assessment) vs. Important Class I/II vs. Critical

## 2. Design, development & vulnerability handling (Annex VII.2)
- [ ] System architecture & hardware security features (Secure Boot, Flash/NVS encryption, debug port lock)
- [ ] Coordinated Vulnerability Disclosure (CVD) policy (`SECURITY.md` + `/.well-known/security.txt`)
- [ ] Internal 24h / 72h ENISA & CSIRT reporting SOP for actively exploited vulnerabilities (mandatory since 11 Sep 2026)
- [ ] Support period declared (minimum 5 years unless expected product lifetime is shorter)

## 3. Cybersecurity risk assessment (Annex VII.3)
- [ ] Threat model covering network interfaces, OTA updates, credential storage, and physical debug ports
- [ ] Resolution evidence for all open `cra-fwcheck` findings (currently {open_crit} critical / {open_high} high)

## 4. Applied standards & test reports (Annex VII.4–5)
- [ ] RED EN 18031-1 / -2 / -3 harmonised standard compliance evidence (mandatory since 1 Aug 2025)
- [ ] Penetration test / lab evaluation report (if required or voluntarily performed)

## 5. SBOM & EU Declaration of Conformity (Annex VII.6–7)
- [ ] Machine-readable CycloneDX/SPDX SBOM archived per release (`sbom.cdx.json` — {len(res.components)} components extracted)
- [ ] Signed EU Declaration of Conformity (Annex V) retained for 10 years
"""

