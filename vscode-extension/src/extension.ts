import * as vscode from "vscode";
import { execFile } from "child_process";
import * as path from "path";
import * as crypto from "crypto";

interface ServiceFinding {
  rule_id?: string;
  severity?: string;
  line?: number;
  col?: number;
  end_col?: number;
  location?: { line?: number; col?: number; end_col?: number };
  message?: string;
  remediation?: string;
}

function getPythonBin(): string {
  return vscode.workspace.getConfiguration("secpolAudit").get<string>("pythonPath", "python3");
}

function getWorkspaceRoot(): string | undefined {
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
}

function runServiceJson(args: string[], cwd: string): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    execFile(
      getPythonBin(),
      ["-m", "secpol_audit", ...args],
      { cwd, timeout: 15000, maxBuffer: 2 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (stdout && stdout.trim().startsWith("{")) {
          try {
            resolve(JSON.parse(stdout));
            return;
          } catch (parseErr) {
            reject(parseErr);
            return;
          }
        }
        if (err) {
          reject(new Error(stderr || err.message));
          return;
        }
        resolve({ output: stdout });
      }
    );
  });
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderSafeWebviewHtml(title: string, bodyText: string): string {
  const nonce = crypto.randomBytes(16).toString("hex");
  const escapedTitle = escapeHtml(title);
  const escapedBody = escapeHtml(bodyText);
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}';" />
  <title>${escapedTitle}</title>
  <style nonce="${nonce}">
    body { font-family: var(--vscode-editor-font-family, monospace); padding: 16px; color: var(--vscode-editor-foreground); background: var(--vscode-editor-background); }
    pre { white-space: pre-wrap; word-break: break-word; line-height: 1.5; }
  </style>
</head>
<body><h2>${escapedTitle}</h2><pre>${escapedBody}</pre></body>
</html>`;
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("secpol-audit");
  context.subscriptions.push(diagnostics);

  context.subscriptions.push(
    vscode.commands.registerCommand("secpolAudit.analyzePolicy", async () => {
      const editor = vscode.window.activeTextEditor;
      const root = getWorkspaceRoot();
      if (!editor || !root) {
        vscode.window.showWarningMessage("Open a QNX .secpol file inside a workspace first.");
        return;
      }
      try {
        const res = await runServiceJson(
          ["check", editor.document.uri.fsPath, "--json", "--no-secpolcompile"],
          root
        );
        const findings = (Array.isArray(res.findings) ? res.findings : []) as ServiceFinding[];
        const items = findings.map((f) => {
          const rawLine = f.location?.line ?? f.line ?? 1;
          const line = Math.min(Math.max(0, rawLine - 1), Math.max(0, editor.document.lineCount - 1));
          const lineLen = editor.document.lineAt(line).text.length;
          const startCol = Math.max(0, (f.location?.col ?? f.col ?? 1) - 1);
          const endCol = f.location?.end_col
            ? Math.min(lineLen, Math.max(startCol + 1, f.location.end_col - 1))
            : lineLen;
          const range = new vscode.Range(line, Math.min(startCol, lineLen), line, endCol);
          const sev =
            f.severity === "CRITICAL" || f.severity === "HIGH" || f.severity === "ERROR"
              ? vscode.DiagnosticSeverity.Error
              : vscode.DiagnosticSeverity.Warning;
          return new vscode.Diagnostic(
            range,
            `[${f.rule_id ?? "SECPOL"}] ${f.message ?? "Policy finding"}`,
            sev
          );
        });
        diagnostics.set(editor.document.uri, items);
        vscode.window.showInformationMessage(`secpol-audit: ${items.length} finding(s) reported.`);
      } catch (err) {
        vscode.window.showErrorMessage(`secpol-audit failed: ${String(err)}`);
      }
    }),

    vscode.commands.registerCommand("secpolAudit.runBuildDoctor", async () => {
      const editor = vscode.window.activeTextEditor;
      const root = getWorkspaceRoot();
      if (!editor || !root) {
        vscode.window.showWarningMessage("Open a QNX .build or .ifs file first.");
        return;
      }
      const pyCode = [
        "-c",
        "import json, sys; from secpol_audit.build_doctor import analyze_build_file; print(json.dumps(analyze_build_file(sys.argv[1]).to_dict()))",
        editor.document.uri.fsPath,
      ];
      execFile(getPythonBin(), pyCode, { cwd: root, timeout: 15000 }, (err, stdout, stderr) => {
        if (err && !stdout) {
          vscode.window.showErrorMessage(`Build Doctor failed: ${stderr || err.message}`);
          return;
        }
        const panel = vscode.window.createWebviewPanel(
          "secpolBuildDoctor",
          "secpol-audit: Build Doctor",
          vscode.ViewColumn.Beside,
          { enableScripts: false }
        );
        panel.webview.html = renderSafeWebviewHtml("QNX Build Doctor Diagnostics", stdout);
      });
    }),

    vscode.commands.registerCommand("secpolAudit.previewRemediation", async () => {
      const editor = vscode.window.activeTextEditor;
      const root = getWorkspaceRoot();
      if (!editor || !root) {
        vscode.window.showWarningMessage("Open a QNX .secpol file first.");
        return;
      }
      const pyCode = [
        "-c",
        "import json, sys; from secpol_audit.service import SecpolPlatformService; print(json.dumps(SecpolPlatformService(sys.argv[1]).preview_remediation(sys.argv[2]), indent=2))",
        root,
        editor.document.uri.fsPath,
      ];
      execFile(getPythonBin(), pyCode, { cwd: root, timeout: 15000 }, (err, stdout, stderr) => {
        if (err && !stdout) {
          vscode.window.showErrorMessage(`Remediation preview failed: ${stderr || err.message}`);
          return;
        }
        const panel = vscode.window.createWebviewPanel(
          "secpolRemediation",
          "secpol-audit: Min-Cut Remediation Preview (Read-Only)",
          vscode.ViewColumn.Beside,
          { enableScripts: false }
        );
        panel.webview.html = renderSafeWebviewHtml("Min-Cut Remediation Diff (No Files Modified)", stdout);
      });
    }),

    vscode.commands.registerCommand("secpolAudit.configureMcp", async () => {
      const root = getWorkspaceRoot() ?? ".";
      const snippet = JSON.stringify(
        {
          servers: {
            "secpol-audit": {
              type: "stdio",
              command: getPythonBin(),
              args: ["-m", "secpol_audit.mcp_server", "--workspace", root],
            },
          },
        },
        null,
        2
      );
      const doc = await vscode.workspace.openTextDocument({ content: snippet, language: "json" });
      await vscode.window.showTextDocument(doc);
    }),

    vscode.commands.registerCommand("secpolAudit.validateMcp", async () => {
      const root = getWorkspaceRoot();
      if (!root) {
        vscode.window.showWarningMessage("Open a workspace folder first.");
        return;
      }
      const pyCode = [
        "-c",
        "import json, sys; from secpol_audit.mcp_server import SecpolMcpServer; s=SecpolMcpServer(sys.argv[1]); print(json.dumps(s.handle_request({'jsonrpc':'2.0','id':1,'method':'initialize','params':{}})))",
        root,
      ];
      execFile(getPythonBin(), pyCode, { cwd: root, timeout: 10000 }, (err, stdout, stderr) => {
        if (err) {
          vscode.window.showErrorMessage(`MCP validation failed: ${stderr || err.message}`);
          return;
        }
        vscode.window.showInformationMessage(`MCP server ready: ${stdout.trim().slice(0, 120)}`);
      });
    }),

    vscode.commands.registerCommand("secpolAudit.openCodelab", async () => {
      const root = getWorkspaceRoot();
      if (!root) return;
      const uri = vscode.Uri.file(path.join(root, "docs", "codelab", "index.html"));
      await vscode.env.openExternal(uri);
    })
  );
}

export function deactivate(): void {
  // No background daemons to tear down
}
