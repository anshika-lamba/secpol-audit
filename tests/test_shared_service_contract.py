"""Cross-surface contract tests for the shared policy analysis service."""

from pathlib import Path

from secpol_audit.mcp_server import SecpolMcpServer
from secpol_audit.service import SecpolPlatformService

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY = "qnx_demo/mutants/M3_2hop_escalate.secpol"


def test_shared_service_and_mcp_return_identical_policy_analysis() -> None:
    expected = SecpolPlatformService(REPO_ROOT).analyze_policy(POLICY)
    actual = SecpolMcpServer(REPO_ROOT)._call_tool(
        "analyze_policy", {"policy_path": POLICY}
    )["structuredContent"]

    assert actual == expected
    assert isinstance(expected["findings"], list)
    assert isinstance(expected["escalation_chains"], list)
    assert expected["escalation_chains"]
    assert all(
        isinstance(path.get("chain"), str) and isinstance(path.get("nodes"), list)
        for path in expected["escalation_chains"]
    )


def test_all_workbench_scenarios_match_service_and_mcp_contracts() -> None:
    """M3/M0 and ADAS snapshots must agree across service, MCP, and dashboard."""
    from harness.generate_dashboard import _relativize_paths, build_dashboard_payload

    dashboard = build_dashboard_payload(REPO_ROOT)
    dashboard_scenarios = {item["id"]: item for item in dashboard["scenarios"]}
    scenarios = {
        "M3_blast_escalate": (
            "qnx_demo/mutants/M3_blast_escalate.secpol",
            "qnx_demo/build_blast.ifs.in",
        ),
        "M0_blast_clean": (
            "qnx_demo/mutants/M0_blast_clean.secpol",
            "qnx_demo/build_blast.ifs.in",
        ),
        "ADAS_12svc_blast": (
            "qnx_demo/mutants/ADAS_12svc_blast.secpol",
            "qnx_demo/build_adas_blast.ifs.in",
        ),
        "ADAS_12svc_fixed_blast": (
            "qnx_demo/mutants/ADAS_12svc_fixed_blast.secpol",
            "qnx_demo/build_adas_blast.ifs.in",
        ),
    }
    mcp = SecpolMcpServer(REPO_ROOT)

    for scenario_id, (policy_path, ifs_path) in scenarios.items():
        service_result = SecpolPlatformService(REPO_ROOT).analyze_policy(
            policy_path, ifs_path=ifs_path
        )
        mcp_result = mcp._call_tool(
            "analyze_policy",
            {"policy_path": policy_path, "ifs_path": ifs_path},
        )["structuredContent"]
        dashboard_result = dashboard_scenarios[scenario_id]["policy_analysis"]

        assert mcp_result == service_result, f"MCP diverged for {scenario_id}"
        assert dashboard_result == _relativize_paths(service_result, REPO_ROOT), (
            f"Dashboard diverged for {scenario_id}"
        )

    vulnerable = dashboard_scenarios["M3_blast_escalate"]["policy_analysis"]
    hardened = dashboard_scenarios["M0_blast_clean"]["policy_analysis"]
    assert any(
        item["chain"] == "ivi_ui_t -> diag_helper_t -> can_hal_t"
        for item in vulnerable["escalation_chains"]
    )
    assert hardened["escalation_chains"] == []
