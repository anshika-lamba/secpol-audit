#!/usr/bin/env python3
"""Build the self-contained secpol-audit engineering workbench.

The snapshot is produced from SecpolPlatformService so the public workbench and
local API use the same analysis implementation. The product landing page is
maintained separately; this generator never overwrites docs/index.html. No
browser-side fixture data is invented and the generated page has no third-party
runtime dependencies.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from secpol_audit.service import SecpolPlatformService  # noqa: E402

SCENARIOS = (
    {
        "id": "M3_blast_escalate",
        "label": "M3 · Vulnerable",
        "short": "M3 / 2-hop path",
        "policy": "qnx_demo/mutants/M3_blast_escalate.secpol",
        "ifs": "qnx_demo/build_blast.ifs.in",
        "log": "evidence/blast/M3_blast_escalate.log",
        "expected": "qnx_demo/blast_expected_probes.json",
    },
    {
        "id": "M0_blast_clean",
        "label": "M0 · Remediated",
        "short": "M0 / hardened",
        "policy": "qnx_demo/mutants/M0_blast_clean.secpol",
        "ifs": "qnx_demo/build_blast.ifs.in",
        "log": "evidence/blast/M0_blast_clean.log",
        "expected": "qnx_demo/blast_expected_probes.json",
    },
    {
        "id": "ADAS_12svc_blast",
        "label": "ADAS · Vulnerable",
        "short": "12-type / vulnerable",
        "policy": "qnx_demo/mutants/ADAS_12svc_blast.secpol",
        "ifs": "qnx_demo/build_adas_blast.ifs.in",
        "log": "evidence/adas_blast/ADAS_12svc_blast.log",
        "expected": "qnx_demo/adas_expected_probes.json",
    },
    {
        "id": "ADAS_12svc_fixed_blast",
        "label": "ADAS · Remediated",
        "short": "12-type / fixed",
        "policy": "qnx_demo/mutants/ADAS_12svc_fixed_blast.secpol",
        "ifs": "qnx_demo/build_adas_blast.ifs.in",
        "log": "evidence/adas_blast/ADAS_12svc_fixed_blast.log",
        "expected": "qnx_demo/adas_expected_probes.json",
    },
)


def _relativize_paths(value: Any, root: Path) -> Any:
    """Remove machine-specific workspace prefixes from the public snapshot."""
    prefix = str(root.resolve())
    if isinstance(value, dict):
        return {key: _relativize_paths(item, root) for key, item in value.items()}
    if isinstance(value, list):
        return [_relativize_paths(item, root) for item in value]
    if isinstance(value, str):
        # Paths also appear embedded in diagnostic prose, not only as standalone
        # values. Strip the workspace prefix wherever it occurs so snapshots
        # remain portable and never expose the build machine's directory.
        value = value.replace(prefix + "/", "")
        return value.replace(prefix, ".")
    return value


def _scenario_payload(svc: SecpolPlatformService, spec: dict[str, str]) -> dict[str, Any]:
    policy_analysis = svc.analyze_policy(spec["policy"], ifs_path=spec["ifs"])
    report = svc.analyze_blast_radius(
        spec["policy"],
        ifs_path=spec["ifs"],
        log_path=spec["log"],
        expected_probes_path=spec["expected"],
        origin="ivi_ui_t",
    )
    origins: dict[str, Any] = {}
    for origin, details in report.get("origins", {}).items():
        origins[origin] = {
            "reachable_types_count": details.get("reachable_types_count", 0),
            "reachable_sinks": details.get("reachable_sinks", []),
            "escalation_chains": details.get("escalation_chains", []),
            "nodes": details.get("nodes", []),
            "receipts": details.get("receipts", []),
        }
    return {
        "id": spec["id"],
        "label": spec["label"],
        "short": spec["short"],
        "policy_path": spec["policy"],
        "ifs_path": spec["ifs"],
        "log_path": spec["log"],
        "expected_probes_path": spec["expected"],
        "policy_hash": report.get("policy_hash"),
        "policy_analysis": policy_analysis,
        "selected_origin": report.get("selected_origin", "ivi_ui_t"),
        "completeness": report.get("completeness", {}),
        "origins": origins,
    }


def build_dashboard_payload(repo_root: Path) -> dict[str, Any]:
    svc = SecpolPlatformService(repo_root)
    manifest = svc.inspect_evidence_manifest()
    scenarios = [_scenario_payload(svc, spec) for spec in SCENARIOS]
    build_doc = svc.run_build_doctor(
        "qnx_demo/build_blast.ifs.in",
        secpol_path="qnx_demo/mutants/M3_blast_escalate.secpol",
    )
    remed = svc.preview_remediation("qnx_demo/mutants/M3_blast_escalate.secpol")
    ipc_deadlock = svc.analyze_ipc_scenario("circular_msgsend_deadlock")
    ipc_healthy = svc.analyze_ipc_scenario("qnx-adas-live")
    witness = svc.build_e2e_witness("ADAS_12svc_blast")
    target = svc.inspect_target("qemu-m3-capture")

    payload = {
        "product": "secpol-audit",
        "product_version": "1.0.0",
        "generated_at_utc": manifest.get("capture_date"),
        "source_commit": manifest.get("source_commit"),
        "capture_date": manifest.get("capture_date"),
        "qnx_sdp_version": manifest.get("qnx_sdp_version"),
        "evidence_manifest": manifest,
        "scenarios": scenarios,
        "remediation": {
            "cut_edges": remed.get("cut_edges", []),
            "before_chains": remed.get("before_chains", []),
            "after_chains": remed.get("after_chains", []),
            "unified_diff": remed.get("unified_diff", ""),
            "already_clean": remed.get("already_clean", False),
            "verified_zero_escalation": remed.get("verified_zero_escalation", False),
            "before_escalation_chains": remed.get("before_escalation_chains", 0),
            "after_escalation_chains": remed.get("after_escalation_chains", 0),
            "total_cut_weight": remed.get("total_cut_weight", 0),
            "preserved_review_edges": remed.get("preserved_review_edges", 0),
            "pruned_gain_priv": remed.get("pruned_gain_priv", []),
        },
        "build_doctor": build_doc,
        "ipc": {"deadlock": ipc_deadlock, "healthy": ipc_healthy},
        "witness": witness,
        "target": target,
    }
    return _relativize_paths(payload, repo_root)


def main() -> int:
    payload = build_dashboard_payload(REPO_ROOT)
    template_path = REPO_ROOT / "web-dashboard" / "template.html"
    template = template_path.read_text(encoding="utf-8")
    data_blob = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    html_doc = template.replace("__DASHBOARD_JSON__", data_blob)

    web_out = REPO_ROOT / "web-dashboard" / "index.html"
    docs_out = REPO_ROOT / "docs" / "workbench.html"
    web_out.parent.mkdir(parents=True, exist_ok=True)
    docs_out.parent.mkdir(parents=True, exist_ok=True)
    web_out.write_text(html_doc, encoding="utf-8")
    docs_out.write_text(html_doc, encoding="utf-8")
    print(f"Generated {web_out.relative_to(REPO_ROOT)} and {docs_out.relative_to(REPO_ROOT)} ({len(html_doc):,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
