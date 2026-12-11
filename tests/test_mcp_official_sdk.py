"""Independent interoperability test using the official Python MCP client SDK.

Exercises the real stdio process through ClientSession rather than manually
constructing JSON-RPC messages.
"""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_official_mcp_sdk_initializes_discovers_and_invokes_server() -> None:
    pytest.importorskip("mcp", reason="install secpol-audit[mcp-test] to run MCP SDK interoperability tests")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def exercise_client() -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "secpol_audit.mcp_server", "--workspace", str(REPO_ROOT)],
            env=env,
        )

        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                initialized = await session.initialize()
                assert initialized.serverInfo.name == "secpol-audit-mcp"
                assert initialized.protocolVersion == "2025-06-18"

                listed_tools = await session.list_tools()
                tools_by_name = {tool.name: tool for tool in listed_tools.tools}
                assert "analyze_policy" in tools_by_name
                assert "preview_remediation" in tools_by_name
                assert tools_by_name["analyze_policy"].annotations.readOnlyHint is True
                assert tools_by_name["preview_remediation"].annotations.destructiveHint is False

                tool_result = await session.call_tool("list_policies", {})
                assert tool_result.isError is False
                assert any(item.type == "text" for item in tool_result.content)
                structured = getattr(tool_result, "structuredContent", None)
                if structured is None:
                    structured = getattr(tool_result, "structured_content", None)
                assert isinstance(structured, dict)
                assert isinstance(structured.get("policies"), list)

                resources = await session.list_resources()
                resource_uris = {str(item.uri) for item in resources.resources}
                assert "secpol://workspace/policies" in resource_uris
                resource = await session.read_resource("secpol://workspace/policies")
                assert resource.contents
                assert '"policies"' in resource.contents[0].text

                prompts = await session.list_prompts()
                prompt_names = {item.name for item in prompts.prompts}
                assert "audit_qnx_policy" in prompt_names
                prompt = await session.get_prompt(
                    "audit_qnx_policy",
                    {"policy_path": "examples/adas_12svc.secpol"},
                )
                assert prompt.messages
                assert "audit_qnx_policy" in prompt.messages[0].content.text

    asyncio.run(exercise_client())
