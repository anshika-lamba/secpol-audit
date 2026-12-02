"""MCP tools added for explanation, policy comparison and trace correlation: read-only and workspace-confined."""

from __future__ import annotations

from pathlib import Path

import pytest

from secpol_audit.mcp_server import TOOL_DEFINITIONS, SecpolMcpServer
from secpol_audit.service import WorkspaceSecurityError

ROOT = Path(__file__).resolve().parents[1]
NEW = ("explain_findings", "compare_policies", "analyze_trace")


def test_new_tools_are_advertised_read_only() -> None:
    by = {t["name"]: t for t in TOOL_DEFINITIONS}
    for name in NEW:
        assert by[name]["annotations"]["readOnlyHint"] is True and by[name]["annotations"]["destructiveHint"] is False
        assert by[name]["inputSchema"]["additionalProperties"] is False


def test_explain_findings_is_template_only_and_grounded() -> None:
    r = SecpolMcpServer(ROOT)._call_tool(
        "explain_findings", {"policy_path": "examples/adas_12svc.secpol", "ifs_path": "examples/adas_12svc.ifs", "finding_ids": ["F1"]}
    )["structuredContent"]
    assert r["provider"] == "template"
    e = r["explanations"][0]
    assert e["finding"] == "F1" and e["source"] == "template" and e["grounded"] is True


def test_compare_policies_over_mcp() -> None:
    r = SecpolMcpServer(ROOT)._call_tool(
        "compare_policies", {"policy_a": "qnx_demo/mutants/M3_fixed.secpol", "policy_b": "qnx_demo/mutants/M3_2hop_escalate.secpol"}
    )["structuredContent"]
    assert r["equivalent"] is False and r["relation"] in {"a_grants_more", "b_grants_more", "incomparable"}


def test_analyze_trace_over_mcp() -> None:
    r = SecpolMcpServer(ROOT)._call_tool(
        "analyze_trace",
        {"trace_path": "examples/synthetic_trace.txt", "policy_path": "examples/adas_12svc.secpol", "ifs_path": "examples/adas_12svc.ifs"},
    )["structuredContent"]
    assert any(f["rule_id"] == "TRACE_UNEXPLAINED_SUCCESS" for f in r["findings"])


@pytest.mark.parametrize(
    "tool,args",
    [
        ("explain_findings", {"policy_path": "../etc/passwd"}),
        ("compare_policies", {"policy_a": "examples/adas_12svc.secpol", "policy_b": "/etc/passwd"}),
        ("analyze_trace", {"trace_path": "../../etc/hosts"}),
    ],
)
def test_new_tools_cannot_read_outside_the_workspace(tool, args) -> None:
    with pytest.raises((WorkspaceSecurityError, FileNotFoundError, ValueError)):
        SecpolMcpServer(ROOT)._call_tool(tool, args)


def test_explain_rejects_unknown_finding_ids() -> None:
    with pytest.raises(ValueError):
        SecpolMcpServer(ROOT)._call_tool("explain_findings", {"policy_path": "examples/adas_12svc.secpol", "finding_ids": ["F99"]})
