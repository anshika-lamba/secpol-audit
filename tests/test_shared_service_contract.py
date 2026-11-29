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
