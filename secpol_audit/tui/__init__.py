"""Terminal UI (TUI) backed by SecpolPlatformService with graceful non-TTY fallback (Part M)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from secpol_audit.service import SecpolPlatformService


def render_tui_snapshot(workspace_root: str | Path, policy_rel: str = "qnx_demo/mutants/M3_blast_escalate.secpol") -> str:
    """Render a deterministic terminal overview using `rich` when available or clean plain text."""
    svc = SecpolPlatformService(workspace_root)
    tc = svc.check_toolchain()
    target = svc.inspect_target("local-mock")
    ipc = svc.analyze_ipc_scenario("circular_msgsend_deadlock")
    manifest = svc.inspect_canonical_evidence_index()
    log_count = len(manifest.get("evidence_logs_sha256", {}))
    for artifact in manifest.get("artifacts", []):
        if isinstance(artifact, dict):
            log_count += len(artifact.get("files", {}))
    pol_summary = svc.analyze_policy(policy_rel) if (Path(workspace_root) / policy_rel).is_file() else None

    lines = [
        "=== secpol-audit QNX 8.0 Platform TUI ===",
        f"Workspace     : {svc.workspace_root}",
        f"Target Profile: {target['target_name']} ({target['evidence_level']}, {target['process_count']} processes)",
        f"QNX SDP / QEMU: qnx_sdp={tc['qnx_sdp_available']} | qemu={tc['qemu_available']}",
        f"Evidence SHA  : {str(manifest.get('source_commit', 'unknown'))[:12]} ({log_count} logs)",
        f"IPC Deadlock  : detected={ipc['deadlock_detected']} ({len(ipc['deadlock_candidates'])} SCC candidate)",
    ]
    if pol_summary:
        lines.append(
            f"Policy Audit  : {pol_summary['policy']} -> {pol_summary['findings_count']} findings, "
            f"{len(pol_summary['escalation_chains'])} escalation chain(s)"
        )
    lines.append("Processes (MOCK):")
    for proc in target["processes"]:
        lines.append(
            f"  PID {proc['pid']:>5}  {proc['name']:<20}  type={proc['secpol_type'] or 'untyped':<16}  state={proc['state']}"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="secpol-audit Terminal UI")
    ap.add_argument("--workspace", default=".")
    ap.add_argument("--policy", default="qnx_demo/mutants/M3_blast_escalate.secpol")
    ns = ap.parse_args(argv)
    out = render_tui_snapshot(ns.workspace, ns.policy)
    sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
