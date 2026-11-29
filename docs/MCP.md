# secpol-audit MCP Server (`secpol-audit-mcp`)

`secpol_audit.mcp_server` implements a zero-dependency, read-only JSON-RPC 2.0 `stdio` Model Context Protocol server backed directly by `SecpolPlatformService`.

## Security Controls
- **Read-only by default:** zero tools modify policies, overwrite files, or run arbitrary shell commands.
- **Workspace confinement:** every file path is resolved via `SecpolPlatformService.resolve_safe_path()` — path traversal (`..`) and symlink escapes outside `--workspace` return `SECURITY_ERROR`.
- **Output bounds & redaction:** responses are capped at 64 KB and scrubbed for common token/password patterns.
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
- **10 Read-Only Tools:** `list_policies`, `check_toolchain`, `analyze_policy`, `analyze_blast_radius`, `preview_remediation`, `run_build_doctor`, `inspect_evidence_manifest`, `inspect_target`, `analyze_ipc_scenario`, `build_witness_report`.
- **3 Resources:** `secpol://workspace/policies`, `secpol://evidence/manifest`, `secpol://codelab/readme`.
- **5 Prompts:** `audit_qnx_policy`, `trace_privilege_escalation`, `review_remediation`, `diagnose_qnx_build`, `investigate_ipc_deadlock`.
