from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .model import SEV_RANK, SEVERITIES
from .report import annex7_checklist, security_md, security_txt, to_cyclonedx, to_json, to_markdown, to_sarif
from .scanner import scan


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="cra-fwcheck",
        description="Offline EU CRA / RED EN 18031 readiness checks for ESP-IDF, PlatformIO/Arduino and Zephyr firmware.")
    ap.add_argument("path", nargs="?", default=".", help="firmware project directory (default: .)")
    ap.add_argument("-o", "--out", default="cra-report", help="output directory (default: cra-report)")
    ap.add_argument("--fail-on", choices=SEVERITIES + ["never"], default="never",
                    help="exit non-zero if any finding is at or above this severity (for CI)")
    ap.add_argument("--cve", action="store_true", help="online: look up candidate CVEs (NVD) and CISA KEV")
    ap.add_argument("--templates", metavar="DOMAIN", help="also write SECURITY.md and security.txt for DOMAIN")
    ap.add_argument("--annex7", action="store_true", help="also write a CRA Annex VII technical-file starter checklist")
    ap.add_argument("--product", help="product name used in the SBOM")
    ap.add_argument("-q", "--quiet", action="store_true")
    ap.add_argument("--version", action="version", version=f"cra-fwcheck {__version__}")
    a = ap.parse_args(argv)

    root = Path(a.path)
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    res = scan(root)
    cves = None
    if a.cve:
        from .cve import lookup
        cves = lookup([c.name for c in res.components] + res.project_types)

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(to_markdown(res, cves), encoding="utf-8")
    (out / "report.json").write_text(to_json(res), encoding="utf-8")
    (out / "report.sarif").write_text(to_sarif(res), encoding="utf-8")
    (out / "sbom.cdx.json").write_text(to_cyclonedx(res, a.product), encoding="utf-8")
    if a.templates:
        (out / "SECURITY.md").write_text(security_md(a.templates), encoding="utf-8")
        (out / "security.txt").write_text(security_txt(a.templates), encoding="utf-8")
    if a.annex7:
        (out / "CRA_ANNEX_VII_CHECKLIST.md").write_text(annex7_checklist(res, a.product), encoding="utf-8")

    if not a.quiet:
        print(f"cra-fwcheck {__version__}: {res.files_scanned} files, detected {', '.join(res.project_types) or 'generic'}")
        for f in res.sorted_findings():
            loc = f"{f.file}:{f.line}" if f.line else f.file
            print(f"  [{f.severity.upper():8}] {f.rule_id:13} {loc}  {f.title}")
        print("  " + ", ".join(f"{res.count(s)} {s}" for s in SEVERITIES))
        print(f"Reports written to {out}/ (report.md, report.json, report.sarif, sbom.cdx.json)")

    if a.fail_on != "never" and any(SEV_RANK[f.severity] <= SEV_RANK[a.fail_on] for f in res.findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
