#!/usr/bin/env python3
"""Generate the public multi-scenario offline Blast Explorer from captured QNX evidence."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.generate_dashboard import SCENARIOS, _relativize_paths
from secpol_audit.blast_html import render_blast_html
from secpol_audit.service import SecpolPlatformService


def build_blast_scenario_pairs(repo_root: Path) -> list[dict[str, Any]]:
    """Build M3 and ADAS before/after pairs from the same service used by Workbench."""
    service = SecpolPlatformService(repo_root)
    reports: dict[str, dict[str, Any]] = {}
    for spec in SCENARIOS:
        report = service.analyze_blast_radius(
            spec["policy"],
            ifs_path=spec["ifs"],
            log_path=spec["log"],
            expected_probes_path=spec["expected"],
        )
        reports[spec["id"]] = _relativize_paths(report, repo_root)

    return [
        {
            "id": "m3",
            "label": "M3 · Vulnerable / remediated",
            "before": reports["M3_blast_escalate"],
            "after": reports["M0_blast_clean"],
        },
        {
            "id": "adas",
            "label": "ADAS · Vulnerable / remediated",
            "before": reports["ADAS_12svc_blast"],
            "after": reports["ADAS_12svc_fixed_blast"],
        },
    ]


def build_blast_explorer_html(repo_root: Path) -> str:
    pairs = build_blast_scenario_pairs(repo_root)
    return render_blast_html(pairs[0]["before"], scenario_pairs=pairs)


def main() -> int:
    output = REPO_ROOT / "docs" / "blast-explorer.html"
    output.parent.mkdir(parents=True, exist_ok=True)
    html_doc = build_blast_explorer_html(REPO_ROOT)
    output.write_text(html_doc, encoding="utf-8")
    print(f"Generated {output.relative_to(REPO_ROOT)} ({len(html_doc):,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
