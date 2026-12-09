"""Comprehensive platform acceptance tests: Min-Cut Oracle, Build Doctor, Provenance, Replay, IPC, Perf, MCP E2E & Security."""

from __future__ import annotations

import itertools
import json
import subprocess
import sys
from pathlib import Path

from secpol_audit.build_doctor import analyze_build_file
from harness.generate_manifest import build_manifest
from secpol_audit.ipc import IpcEdge, analyze_ipc_topology, build_demo_scenarios
from secpol_audit.perf import summarize_clock_cycles
from secpol_audit.provenance import BuildWitnessChain
from secpol_audit.remediate import _edmonds_karp_min_cut, compute_min_cut_edges
from secpol_audit.replay import (
    CLASS_BIT_IDENTICAL,
    CLASS_DIFFERENT,
    CLASS_INCONCLUSIVE,
    CLASS_SAME_SECURITY_DECISION,
    ReplayCapture,
    compare_replays,
)
from secpol_audit.service import SecpolPlatformService, WorkspaceSecurityError, redact_secrets
from secpol_audit.target import inspect_mock_target, parse_pidin_output, parse_slog2info_output
from secpol_audit.tui import render_tui_snapshot

REPO_ROOT = Path(__file__).resolve().parent.parent


def _brute_force_min_cut_oracle(
    edges: dict[tuple[str, str], int],
    src: str,
    snk: str,
) -> int:
    """Independent exhaustive subset oracle over all S-T partitions on small graphs."""
    nodes = sorted({u for u, _ in edges} | {v for _, v in edges} | {src, snk})
    mid = [n for n in nodes if n not in (src, snk)]
    best = None
    for r in range(len(mid) + 1):
        for subset in itertools.combinations(mid, r):
            S = {src, *subset}
            cost = sum(cap for (u, v), cap in edges.items() if u in S and v not in S)
            if best is None or cost < best:
                best = cost
    return 0 if best is None else best


def test_min_cut_matches_exhaustive_oracle_and_handles_huge_weights() -> None:
    """Part C: verify Edmonds-Karp matches exhaustive oracle even with weights > 10**9."""
    # Graph 1: small weighted graph with huge capacities exceeding old 10**9 limit
    huge = 5 * 10**12
    caps = {
        ("S", "A"): huge,
        ("A", "B"): 3 * 10**11,
        ("B", "T"): 2 * 10**11,
        ("A", "C"): 4 * 10**11,
        ("C", "T"): 1 * 10**11,
    }
    safe_inf = sum(caps.values()) + 1
    flow, cut = _edmonds_karp_min_cut(caps, "S", "T", inf_capacity=safe_inf)
    oracle = _brute_force_min_cut_oracle(caps, "S", "T")
    assert flow == oracle == 3 * 10**11
    assert sum(caps[e] for e in cut) == oracle


def test_build_doctor_detects_all_core_defects_and_emits_sarif(tmp_path: Path) -> None:
    """Part G: verify BD-001..BD-014 diagnostics and SARIF 2.1.0 output."""
    secpol = tmp_path / "p.secpol"
    secpol.write_text("type valid_t;\n", encoding="utf-8")
    bad_build = tmp_path / "bad.build"
    bad_build.write_text(
        "[+script] startup-script = {\n"
        "  on -T undeclared_t /proc/boot/app\n"
        "}\n"
        "[perms=0999 uid=root unknown_attr=1]\n"
        "/proc/boot/a=/abs/host/a\n"
        "/proc/boot/a=missing/rel.bin\n"
        "ref=${UNDEFINED_VAR}\n",
        encoding="utf-8",
    )
    rep = analyze_build_file(bad_build, secpol_path=secpol, host_root=tmp_path)
    rule_ids = {d.rule_id for d in rep.diagnostics}
    assert "BD-003" in rule_ids  # duplicate target path
    assert "BD-004" in rule_ids  # undefined var
    assert "BD-005" in rule_ids  # invalid octal perms
    assert "BD-006" in rule_ids  # unknown attr
    assert "BD-007" in rule_ids  # non-numeric uid
    assert "BD-010" in rule_ids  # absolute host path
    assert "BD-014" in rule_ids  # undeclared security type
    sarif = rep.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(rep.diagnostics)


def test_provenance_hash_chain_detects_tampering_and_blocks_ai_self_approval(tmp_path: Path) -> None:
    """Part I: verify hash-chain integrity, tamper detection, and human-only review gate."""
    art = tmp_path / "artifact.log"
    art.write_text("ok\n", encoding="utf-8")
    chain = BuildWitnessChain(chain_id="test-chain")
    chain.append("BUILD_STARTED", {"cmd": "make"})
    chain.record_artifact("artifact.log", art)
    assert chain.verify_chain(base_dir=tmp_path) == (True, [])
    assert any("Human review not ACCEPTED" in r for r in chain.not_ready_reasons())

    # AI self-approval must raise PermissionError
    try:
        chain.set_human_review("ACCEPTED", reviewer="gemini", is_human=True)
        raise AssertionError("Expected PermissionError for AI reviewer")
    except PermissionError:
        pass

    chain.set_human_review("ACCEPTED", reviewer="Anshika Lamba", notes="Verified QEMU logs", is_human=True)
    assert chain.not_ready_reasons() == []
    assert "VALID" in chain.to_markdown()
    assert "<!doctype html>" in chain.to_html()

    # Tampering an artifact must fail verification
    art.write_text("tampered\n", encoding="utf-8")
    ok, errs = chain.verify_chain(base_dir=tmp_path)
    assert not ok
    assert any("SHA-256 mismatch" in e for e in errs)


def test_replay_cross_target_classification() -> None:
    """Part J: verify deterministic replay classification and regression detection."""
    base = ReplayCapture("s1", "host", "h1", "raw-1", {"e1": "DENY"}, ("ev1",), 100, 10)
    same = ReplayCapture("s1", "qemu", "h1", "raw-1", {"e1": "DENY"}, ("ev1",), 120, 15)
    diff_fmt = ReplayCapture("s1", "qemu", "h1", "raw-2", {"e1": "DENY"}, ("ev2",), 120, 15)
    reg = ReplayCapture("s1", "qemu", "h1", "raw-3", {"e1": "ALLOW"}, ("ev1",), 120, 15)
    mismatch_in = ReplayCapture("s1", "qemu", "h2", "raw-1", {"e1": "DENY"}, ("ev1",), 120, 15)

    assert compare_replays(base, same).classification == CLASS_BIT_IDENTICAL
    assert compare_replays(base, diff_fmt).classification == CLASS_SAME_SECURITY_DECISION
    c_reg = compare_replays(base, reg)
    assert c_reg.classification == CLASS_DIFFERENT and c_reg.regression_detected
    assert compare_replays(base, mismatch_in).classification == CLASS_INCONCLUSIVE


def test_ipc_tarjan_scc_and_perf_clock_cycles() -> None:
    """Part E & F: verify Tarjan SCC deadlock detection and ClockCycles percentile summary."""
    sc = build_demo_scenarios()
    r_dead = analyze_ipc_topology(sc["circular_msgsend_deadlock"])
    r_ok = analyze_ipc_topology(sc["healthy_request_reply"])
    assert len(r_dead.deadlock_candidates) == 1
    assert len(r_ok.deadlock_candidates) == 0

    perf = summarize_clock_cycles([1000, 1200, 1500, 2000, 5000], cycles_per_sec=1_000_000_000, benchmark_name="MsgSend")
    assert perf.median_ns == 1500.0
    assert perf.worst_observed_ns == 5000.0
    assert "NOT formal Worst-Case Execution Time" in perf.wcet_disclaimer


def test_target_parsers_and_secret_redaction() -> None:
    """Part D & O: verify pidin/slog2info parsers and secret redaction."""
    procs = parse_pidin_output("pid name\n1 procnto-smp-instr\n16388 kprobe ivi_ui_t\n")
    assert len(procs) == 2 and procs[1].secpol_type == "ivi_ui_t"
    logs = parse_slog2info_output("Nov 29 02:34:01.001 sentry.4098 WARN denied\n", severity_filter="WARN")
    assert len(logs) == 1 and logs[0].pid == 4098
    mock = inspect_mock_target()
    assert mock.evidence_level == "MOCK" and mock.cpu_percent is None
    assert "[REDACTED]" in redact_secrets("token=ghp_1234567890abcdefghijklmno")


def test_mcp_stdio_subprocess_e2e_and_security_confinement(tmp_path: Path) -> None:
    """Part K & O: real subprocess stdio JSON-RPC 2.0 E2E test + path traversal & symlink escape rejection."""
    # Create symlink escape pointing outside workspace
    outside = tmp_path / "outside_secret.secpol"
    outside.write_text("type secret_t;\n", encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    escape_link = ws / "escape.secpol"
    escape_link.symlink_to(outside)

    svc = SecpolPlatformService(ws)
    try:
        svc.resolve_safe_path("../outside_secret.secpol")
        raise AssertionError("Expected WorkspaceSecurityError on .. traversal")
    except WorkspaceSecurityError:
        pass
    try:
        svc.resolve_safe_path("escape.secpol")
        raise AssertionError("Expected WorkspaceSecurityError on symlink escape")
    except WorkspaceSecurityError:
        pass

    # Real subprocess stdio MCP protocol E2E against actual repo root
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "inspect_evidence_manifest", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "analyze_policy", "arguments": {"policy_path": "../../etc/passwd"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "resources/list", "params": {}},
        {"jsonrpc": "2.0", "id": 6, "method": "resources/read", "params": {"uri": "secpol://evidence/manifest"}},
        {"jsonrpc": "2.0", "id": 7, "method": "prompts/list", "params": {}},
        {"jsonrpc": "2.0", "id": 8, "method": "prompts/get", "params": {"name": "audit_qnx_policy", "arguments": {"policy_path": "qnx_demo/mutants/M3_blast_escalate.secpol"}}},
    ]
    stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "secpol_audit.mcp_server", "--workspace", str(REPO_ROOT)],
        input=stdin_payload,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(responses) == 8  # notification has no response
    by_id = {r["id"]: r for r in responses}
    assert by_id[1]["result"]["serverInfo"]["name"] == "secpol-audit-mcp"
    advertised = sorted(t["name"] for t in by_id[2]["result"]["tools"])
    assert advertised == sorted(
        [
            "analyze_blast_radius", "analyze_ipc_scenario", "analyze_policy", "analyze_trace", "build_witness_report",
            "check_toolchain", "compare_policies", "explain_findings", "inspect_evidence_manifest", "inspect_target",
            "list_policies", "preview_remediation", "run_build_doctor",
        ]
    ), advertised
    assert all(t["annotations"]["readOnlyHint"] and not t["annotations"]["destructiveHint"] for t in by_id[2]["result"]["tools"])
    assert by_id[3]["result"]["isError"] is False
    canonical_sha = json.loads((REPO_ROOT / "evidence" / "MANIFEST.json").read_text(encoding="utf-8"))["canonical_capture"]["source_commit"]
    assert canonical_sha in by_id[3]["result"]["content"][0]["text"]
    assert by_id[4]["result"]["isError"] is True
    assert "SECURITY_ERROR" in by_id[4]["result"]["content"][0]["text"]
    assert len(by_id[5]["result"]["resources"]) == 3
    assert canonical_sha in by_id[6]["result"]["contents"][0]["text"]
    assert len(by_id[7]["result"]["prompts"]) == 5
    assert "untrusted data" in by_id[8]["result"]["messages"][0]["content"]["text"]


def test_tui_renders_consistent_snapshot() -> None:
    """Part M: verify TUI renders cleanly in non-interactive mode from shared service."""
    out = render_tui_snapshot(REPO_ROOT)
    assert "secpol-audit QNX 8.0 Platform TUI" in out
    canonical_sha = json.loads((REPO_ROOT / "evidence" / "MANIFEST.json").read_text(encoding="utf-8"))["canonical_capture"]["source_commit"]
    assert canonical_sha[:12] in out
    assert "detected=True" in out


def test_live_qnx8_qemu_capture_target_ipc_and_e2e_witness() -> None:
    """Verify real QNX 8.0 QEMU capture parsing across Target, IPC, and Build->Boot->Runtime Witness."""
    svc = SecpolPlatformService(REPO_ROOT)

    tgt = svc.inspect_target("qemu-m3-capture")
    assert tgt["evidence_level"] == "QNX8_QEMU_CAPTURE"
    assert "4059372418" in tgt["qnx_version"]
    assert tgt["process_count"] >= 4
    assert tgt["cpu_percent"] is None

    ipc = svc.analyze_ipc_scenario("qnx-adas-live")
    assert ipc["edge_count"] >= 10
    assert ipc["deadlock_detected"] is False
    assert "ADAS_12svc_blast.log" in ipc["disclaimer"]

    w = svc.build_e2e_witness("ADAS_12svc_blast")
    assert w["chain_valid"] is True
    ev_types = [e["event_type"] for e in w["events"]]
    assert "BUILD_DOCTOR_VERIFIED" in ev_types
    assert "RUNTIME_BLAST_VERIFIED" in ev_types
    rt = [e for e in w["events"] if e["event_type"] == "RUNTIME_BLAST_VERIFIED"][0]["payload"]
    assert rt["result"] == "COMPLETE"
    assert rt["probes_completed"] == 16
    assert rt["kernel_policy_id"] == 2418320052


def test_fastapi_live_api_endpoints_and_security() -> None:
    """Verify live FastAPI backend endpoints serve real service data and reject path traversal."""
    import asyncio
    import pytest

    pytest.importorskip("fastapi", reason="optional [web] extra not installed")
    from secpol_audit.api_server import create_app

    app = create_app(REPO_ROOT)
    routes = {r.path: r.endpoint for r in app.routes if hasattr(r, "endpoint")}
    assert "/api/health" in routes
    health = routes["/api/health"]()
    assert health["mode"] == "LIVE_API"

    tgt = routes["/api/target"](profile="qemu-m3-capture")
    assert tgt["evidence_level"] == "QNX8_QEMU_CAPTURE"

    ipc = routes["/api/ipc"](source="qnx-adas-live")
    assert ipc["edge_count"] >= 10

    wit = routes["/api/witness"](target="ADAS_12svc_blast")
    assert wit["chain_valid"] is True

    from fastapi import HTTPException
    try:
        routes["/api/analyze"](policy_path="../../etc/passwd", ifs_path=None)
        raise AssertionError("Expected HTTPException(400) on path traversal")
    except HTTPException as exc:
        assert exc.status_code == 400


def test_build_doctor_preserves_comma_separated_attribute_values_and_reports_static_confidence(tmp_path: Path) -> None:
    build = tmp_path / "comma.build"
    build.write_text(
        "[virtual=x86_64,bios -compress]\n"
        "startup-x86\n"
        "[+script] startup-script = {\n"
        "  display_msg ready\n"
        "}\n",
        encoding="utf-8",
    )
    report = analyze_build_file(build)
    assert "BD-006" not in {diagnostic.rule_id for diagnostic in report.diagnostics}
    assert all(diagnostic.category != "COMPILER_CONFIRMED" for diagnostic in report.diagnostics)
    assert all(diagnostic.category in {"STATIC_ANALYSIS", "HEURISTIC"} for diagnostic in report.diagnostics)


def test_build_doctor_fails_closed_on_invalid_utf8(tmp_path: Path) -> None:
    build = tmp_path / "invalid.build"
    build.write_bytes(b"[+script] startup-script = {\n\xff\n}\n")
    report = analyze_build_file(build)
    assert report.error_count == 1
    assert report.diagnostics[0].rule_id == "BD-015"
    assert report.diagnostics[0].category == "STATIC_ANALYSIS"


def test_manifest_hashes_generated_images_policies_and_nested_logs(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    policies = tmp_path / "policies"
    images = tmp_path / "images"
    (evidence / "nested").mkdir(parents=True)
    policies.mkdir()
    images.mkdir()
    (evidence / "nested" / "M0.log").write_text("kernel event\n", encoding="utf-8")
    (policies / "M0.secpol").write_text("type app_t;\n", encoding="utf-8")
    (images / "M0.ifs").write_bytes(b"qnx-ifs-image")
    (images / "M0.secpol.bin").write_bytes(b"compiled-policy")
    manifest = build_manifest(
        evidence_dir=evidence,
        policies_dir=policies,
        images_dir=images,
        build_command="test-build",
    )
    assert set(manifest["evidence_logs_sha256"]) == {"nested/M0.log"}
    assert set(manifest["policies_sha256"]) == {"M0.secpol"}
    assert set(manifest["images_sha256"]) == {"M0.ifs"}
    assert set(manifest["compiled_policies_sha256"]) == {"M0.secpol.bin"}
    assert all(len(value) == 64 for group in (
        manifest["evidence_logs_sha256"], manifest["policies_sha256"], manifest["images_sha256"], manifest["compiled_policies_sha256"]
    ) for value in group.values())


def test_landing_topology_has_separate_fallback_depth_and_context_recovery() -> None:
    html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "topology-fallback" in html
    assert "fallbackCanvas.getContext('2d')" in html
    assert "webglcontextlost" in html
    assert "webglcontextrestored" in html
    assert "gl.DEPTH_TEST" in html
    assert "gl.DEPTH_BUFFER_BIT" in html


def test_api_serves_packaged_dashboard_when_workspace_has_no_generated_assets(tmp_path: Path) -> None:
    import pytest

    pytest.importorskip("fastapi", reason="optional [web] extra not installed")
    from secpol_audit.api_server import create_app

    app = create_app(tmp_path)
    routes = {r.path: r.endpoint for r in app.routes if hasattr(r, "endpoint")}
    html = routes["/"]()
    assert "Workspace health" in html
    assert "Policy analysis" in html
    assert "web-dashboard/index.html" not in html
