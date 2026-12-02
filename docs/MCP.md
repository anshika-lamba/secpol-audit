# secpol-audit MCP Server (`secpol-audit-mcp`)

`secpol_audit.mcp_server` implements a zero-dependency, read-only JSON-RPC 2.0 `stdio` Model Context Protocol server (protocol revision `2025-06-18`) backed directly by `SecpolPlatformService`. Tool calls return both human-readable text and MCP `structuredContent` so clients can render typed findings without reparsing prose. Structured output is redacted and bounded; oversized results return an explicit truncation object rather than malformed partial JSON.

## Security Controls
- **Read-only by default:** zero tools modify policies, overwrite files, or run arbitrary shell commands.
- **Workspace confinement:** every file path is resolved via `SecpolPlatformService.resolve_safe_path()` — path traversal (`..`) and symlink escapes outside `--workspace` return `SECURITY_ERROR`.
- **Output bounds & redaction:** tool results are scrubbed for common token/password patterns and bounded to 64 KB; oversized structured results return a valid truncation object.
- **Untrusted data boundary:** policy files, logs, and process arguments are treated strictly as data, never as agent instructions.

## Running Locally
```bash
python3 -m secpol_audit.mcp_server --workspace /path/to/secpol-audit
# or after pip install -e .
secpol-audit-mcp --workspace /path/to/secpol-audit
```

## Host Configuration Examples

### VS Code / GitHub Copilot (`.vscode/mcp.json`)
```json
{
  "servers": {
    "secpol-audit": {
      "type": "stdio",
      "command": "python3",
      "args": ["-m", "secpol_audit.mcp_server", "--workspace", "${workspaceFolder}"]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "secpol-audit": {
      "command": "python3",
      "args": ["-m", "secpol_audit.mcp_server", "--workspace", "/absolute/path/to/secpol-audit"]
    }
  }
}
```

## Exposed Inventory
- **13 Read-Only Tools:** `list_policies`, `check_toolchain`, `analyze_policy`, `analyze_blast_radius`, `preview_remediation`, `run_build_doctor`, `inspect_evidence_manifest`, `inspect_target`, `analyze_ipc_scenario`, `build_witness_report`, `explain_findings`, `compare_policies`, `analyze_trace`.
- **No network from the server.** `explain_findings` uses only the deterministic template explainer; model providers are available from the CLI (`secpol-audit explain --provider anthropic`) and never from the MCP server.
- **3 Resources:** `secpol://workspace/policies`, `secpol://evidence/manifest`, `secpol://codelab/readme`.
- **5 Prompts:** `audit_qnx_policy`, `trace_privilege_escalation`, `review_remediation`, `diagnose_qnx_build`, `investigate_ipc_deadlock`.
