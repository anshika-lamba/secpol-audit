# secpol-audit for VS Code

QNX Neutrino 8.0 security-policy analysis, privilege-path exploration, Build Doctor diagnostics, remediation preview, and MCP setup.

> Availability: this repository contains the extension source. This README does not claim a Visual Studio Marketplace listing or a signed VSIX release.

## Requirements
- Visual Studio Code 1.85 or newer
- Node.js and npm (for building the extension)
- Python 3.10+ with this repository installed in the selected environment
- A workspace containing relevant .secpol, .ifs, or .build files

The extension is a host-side interface to secpol-audit. It does not provide the QNX SDP toolchain or prove target execution.

## Run from source
From the repository root, run:

    cd vscode-extension
    npm install
    npm run compile

Open the repository in VS Code and press F5 to launch an Extension Development Host. This uses the source tree; it is not a Marketplace installation.

Install the Python project in the environment the extension should use:

    python3 -m pip install -e .

If the executable is not python3, set secpolAudit.pythonPath in VS Code settings to the correct Python executable.

## Commands
Open the Command Palette and search for secpol-audit:

| Command | Purpose |
| --- | --- |
| Analyze Active QNX Policy (.secpol) | Analyze the active policy file |
| Explore Privilege Paths | Inspect multi-hop privilege reachability |
| Run Build Doctor (.build / .ifs) | Review build and policy wiring |
| Preview Min-Cut Remediation Diff | Preview a proposed remediation; no silent policy edits |
| Configure MCP Server | Configure the local MCP server |
| Validate MCP Configuration | Check the host MCP configuration |
| Open Interactive Codelab | Open the guided codelab |

## MCP server
The extension's MCP workflow uses the repository's read-only stdio server. A workspace-level VS Code configuration can be created at .vscode/mcp.json:

    {
      "servers": {
        "secpol-audit": {
          "type": "stdio",
          "command": "python3",
          "args": ["-m", "secpol_audit.mcp_server", "--workspace", "${workspaceFolder}"]
        }
      }
    }

Replace python3 with the executable from the environment where the package is installed, if necessary. For Claude Desktop configuration and the full inventory, see docs/MCP.md and docs/integrations.html.

## Security and evidence boundaries
- MCP tools are read-only by default; they do not modify policies or run arbitrary shell commands.
- File access is confined to the configured workspace, including symlink-escape checks.
- Common token/password patterns are redacted and structured output is bounded.
- Workspace policy files, logs, and process arguments are treated as untrusted data, not agent instructions.
- Host-side analysis is distinct from QNX-target execution. Runtime claims must be tied to committed QNX 8.0 QEMU captures or a fresh target run.

## Troubleshooting
- Python module not found: install the repository with python3 -m pip install -e . in the environment selected by secpolAudit.pythonPath.
- Wrong Python interpreter: set secpolAudit.pythonPath to the full path of the intended executable.
- No policy files detected: open the repository or policy workspace folder, not only the extension subfolder.
- MCP host does not show the server: check the host's MCP configuration path and reload/restart the host.
- TypeScript build fails: confirm Node/npm are installed, run npm install, then npm run compile.

## License
MIT.