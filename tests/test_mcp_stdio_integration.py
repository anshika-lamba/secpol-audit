"""Black-box MCP stdio client integration test.

This deliberately speaks JSON-RPC over the same stdin/stdout transport used by
MCP clients. It verifies the complete process boundary, not only private
server methods.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _rpc(method: str, request_id: int, params: dict | None = None) -> dict:
    message = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        message["params"] = params
    return message


def test_mcp_stdio_client_initialize_discover_and_call() -> None:
    requests = [
        _rpc("initialize", 1, {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "secpol-audit-ci-client", "version": "1.0"},
        }),
        {
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        },
        _rpc("tools/list", 2),
        _rpc("tools/call", 3, {
            "name": "list_policies",
            "arguments": {},
        }),
    ]
    wire_input = "".join(json.dumps(item) + "\n" for item in requests)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "secpol_audit.mcp_server",
            "--workspace",
            str(REPO_ROOT),
        ],
        input=wire_input,
        text=True,
        capture_output=True,
        cwd=REPO_ROOT,
        env=env,
        timeout=20,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert not completed.stderr.strip(), completed.stderr
    responses = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
    assert [item["id"] for item in responses] == [1, 2, 3]

    initialized = responses[0]["result"]
    assert initialized["protocolVersion"] == "2025-06-18"
    assert initialized["serverInfo"]["name"] == "secpol-audit-mcp"
    assert {"tools", "resources", "prompts"} <= set(initialized["capabilities"])

    tools = responses[1]["result"]["tools"]
    by_name = {tool["name"]: tool for tool in tools}
    assert "analyze_policy" in by_name
    assert by_name["analyze_policy"]["annotations"]["readOnlyHint"] is True
    assert by_name["preview_remediation"]["annotations"]["destructiveHint"] is False

    call = responses[2]["result"]
    assert call["isError"] is False
    assert isinstance(call["structuredContent"], dict)
    assert isinstance(call["structuredContent"]["policies"], list)
    assert json.loads(call["content"][0]["text"]) == call["structuredContent"]
