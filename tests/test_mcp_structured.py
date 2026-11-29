"""MCP structured-output and bounded-response contract tests."""

from __future__ import annotations

import json
from pathlib import Path

from secpol_audit.mcp_server import PROTOCOL_VERSION, SecpolMcpServer

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_mcp_tool_results_include_redacted_structured_content() -> None:
    server = SecpolMcpServer(REPO_ROOT)
    result = server._call_tool("list_policies", {})
    assert result["isError"] is False
    assert isinstance(result["structuredContent"], dict)
    assert isinstance(result["structuredContent"]["policies"], list)
    text = result["content"][0]["text"]
    assert json.loads(text) == result["structuredContent"]


def test_mcp_structured_content_is_redacted_and_bounded() -> None:
    server = SecpolMcpServer(REPO_ROOT)
    redacted = server._bounded_result({"token": "ghp_1234567890abcdefghijklmnop"})
    assert "[REDACTED]" in json.dumps(redacted)

    bounded = server._bounded_result({"large": "x" * 70_000})
    assert bounded["truncated"] is True
    assert bounded["original_chars"] > 64_000
    assert len(json.dumps(bounded)) < 64_000


def test_mcp_protocol_version_advertises_structured_content_support() -> None:
    assert PROTOCOL_VERSION == "2025-06-18"
