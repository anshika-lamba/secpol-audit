import * as vscode from "vscode";
import { execFile } from "child_process";
import * as path from "path";
import * as crypto from "crypto";

interface ServiceFinding {
  rule_id?: string; severity?: string; line?: number; col?: number; end_col?: number;
  location?: { line?: number; col?: number; end_col?: number };
  message?: string; remediation?: string;
}
type JsonObject = Record<string, unknown>;

function getPythonBin(): string {
  return vscode.workspace.getConfiguration("secpolAudit").get<string>("pythonPath", "python3");
}
function getWorkspaceRoot(): string | undefined {
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
}
function runPython(args: string[], cwd: string, timeout = 15000): Promise<string> {
  return new Promise((resolve, reject) => execFile(getPythonBin(), args, { cwd, timeout, maxBuffer: 4 * 1024 * 1024 },
    (err, stdout, stderr) => err ? reject(new Error(stderr || err.message)) : resolve(stdout)));
}
function runPlatformJson(script: string, args: string[], cwd: string): Promise<JsonObject> {
  return runPython(["-c", script, ...args], cwd).then((stdout) => {
    try { return JSON.parse(stdout) as JsonObject; }
    catch { throw new Error("secpol-audit service returned invalid JSON."); }
  });
}
function analyzePolicy(policyPath: string, workspaceRoot: string): Promise<JsonObject> {
  return runPlatformJson(
    "import json,sys; from secpol_audit.service import SecpolPlatformService; print(json.dumps(SecpolPlatformService(sys.argv[1]).analyze_policy(sys.argv[2])))",
    [workspaceRoot, policyPath], workspaceRoot);
}
function escapeHtml(raw: string): string {
  return raw.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function renderSafeWebviewHtml(title: string, bodyText: string): string {
  const nonce = crypto.randomBytes(16).toString("hex");
  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}';"/>
<title>${escapeHtml(title)}</title><style nonce="${nonce}">
body{font-family:var(--vscode-editor-font-family,monospace);padding:16px;color:var(--vscode-editor-foreground);background:var(--vscode-editor-background)}
pre{white-space:pre-wrap;word-break:break-word;line-height:1.5}</style></head>
<body><h2>${escapeHtml(title)}</h2><pre>${escapeHtml(bodyText)}</pre></body></html>`;
}
function policyDocument(doc: vscode.TextDocument): boolean {
  return /\.secpol$/i.test(doc.uri.fsPath);
}
function severity(value?: string): vscode.DiagnosticSeverity {
  return ["CRITICAL", "HIGH", "ERROR"].includes((value || "").toUpperCase())
    ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning;
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("secpol-audit");
  const analysisGeneration = new Map<string, number>();
  context.subscriptions.push(diagnostics);

  const analyzeDocument = async (doc: vscode.TextDocument): Promise<void> => {
    if (doc.isUntitled || !policyDocument(doc)) return;
    const root = getWorkspaceRoot();
    if (!root) return;
    const documentKey = doc.uri.toString();
    const generation = (analysisGeneration.get(documentKey) ?? 0) + 1;
    const documentVersion = doc.version;
    analysisGeneration.set(documentKey, generation);
    try {
      const res = await analyzePolicy(doc.uri.fsPath, root);
      if (analysisGeneration.get(documentKey) !== generation || doc.version !== documentVersion) return;
      const findings = (Array.isArray(res.findings) ? res.findings : []) as ServiceFinding[];
      diagnostics.set(doc.uri, findings.map((f) => {
        const rawLine = f.location?.line ?? f.line ?? 1;
        const line = Math.min(Math.max(0, rawLine - 1), Math.max(0, doc.lineCount - 1));
        const lineLen = doc.lineAt(line).text.length;
        const start = Math.min(lineLen, Math.max(0, (f.location?.col ?? f.col ?? 1) - 1));
        const end = f.location?.end_col
          ? Math.min(lineLen, Math.max(start + 1, f.location.end_col - 1)) : lineLen;
        const item = new vscode.Diagnostic(new vscode.Range(line, start, line, end),
          `[${f.rule_id ?? "SECPOL"}] ${f.message ?? "Policy finding"}`, severity(f.severity));
        item.source = "secpol-audit";
        item.code = f.rule_id;
        if (f.remediation) item.message += `\\nSuggested review: ${f.remediation}`;
        return item;
      }));
    } catch (err) {
      if (analysisGeneration.get(documentKey) === generation) {
        vscode.window.setStatusBarMessage(`secpol-audit: analysis failed — ${String(err)}`, 5000);
      }
    }
  };

  const refreshActive = async (): Promise<void> => {
    const doc = vscode.window.activeTextEditor?.document;
    if (doc) await analyzeDocument(doc);
  };

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => { void analyzeDocument(doc); }),
    vscode.workspace.onDidSaveTextDocument((doc) => { void analyzeDocument(doc); }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      const key = doc.uri.toString();
      analysisGeneration.set(key, (analysisGeneration.get(key) ?? 0) + 1);
      diagnostics.delete(doc.uri);
    }),
    vscode.window.onDidChangeActiveTextEditor((editor) => { if (editor) void analyzeDocument(editor.document); })
  );

  context.subscriptions.push(vscode.commands.registerCommand("secpolAudit.analyzePolicy", async () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor || !policyDocument(editor.document)) {
      vscode.window.showWarningMessage("Open a QNX .secpol file inside a workspace first."); return;
    }
    await analyzeDocument(editor.document);
    const count = diagnostics.get(editor.document.uri)?.length ?? 0;
    vscode.window.showInformationMessage(`secpol-audit: ${count} finding(s). Select a diagnostic to jump to its source.`);
  }));

  context.subscriptions.push(vscode.commands.registerCommand("secpolAudit.explorePaths", async () => {
    const editor = vscode.window.activeTextEditor;
    const root = getWorkspaceRoot();
    if (!editor || !root || !policyDocument(editor.document)) {
      vscode.window.showWarningMessage("Open a QNX .secpol file inside a workspace first."); return;
    }
    try {
      const result = await analyzePolicy(editor.document.uri.fsPath, root);
      // VS Code and MCP consume the same shared service-layer contract.
      const chains = Array.isArray(result.escalation_chains) ? result.escalation_chains as JsonObject[] : [];
      if (!chains.length) { vscode.window.showInformationMessage("No escalation paths reported by static analysis."); return; }
      const picks = chains.map((chain, index) => {
        const nodes = Array.isArray(chain.nodes) ? chain.nodes.join(" → ")
          : typeof chain.chain === "string" ? chain.chain
          : Array.isArray(chain.types) ? chain.types.join(" → ")
          : JSON.stringify(chain);
        return { label: `Path ${index + 1}`, description: String(nodes).slice(0, 180), detail: JSON.stringify(chain, null, 2) };
      });
      const selected = await vscode.window.showQuickPick(picks, {
        title: "Privilege path explorer", placeHolder: "Select a statically inferred escalation path"
      });
      if (selected) {
        const panel = vscode.window.createWebviewPanel("secpolPaths", "secpol-audit: Privilege Path", vscode.ViewColumn.Beside,
          { enableScripts: false });
        panel.webview.html = renderSafeWebviewHtml("Static privilege path (not runtime proof)", selected.detail);
      }
    } catch (err) { vscode.window.showErrorMessage(`Path analysis failed: ${String(err)}`); }
  }));

  context.subscriptions.push(vscode.commands.registerCommand("secpolAudit.runBuildDoctor", async () => {
    const editor = vscode.window.activeTextEditor; const root = getWorkspaceRoot();
    if (!editor || !root || !/\.(build|ifs)(\.in)?$/i.test(editor.document.uri.fsPath)) {
      vscode.window.showWarningMessage("Open a QNX .build or .ifs file first."); return;
    }
    try {
      const stdout = await runPython(["-c",
        "import json,sys; from secpol_audit.service import SecpolPlatformService; print(json.dumps(SecpolPlatformService(sys.argv[1]).run_build_doctor(sys.argv[2]),indent=2))",
        root, editor.document.uri.fsPath], root);
      const panel = vscode.window.createWebviewPanel("secpolBuildDoctor", "secpol-audit: Build Doctor",
        vscode.ViewColumn.Beside, { enableScripts: false });
      panel.webview.html = renderSafeWebviewHtml("QNX Build Doctor Diagnostics", stdout);
    } catch (err) { vscode.window.showErrorMessage(`Build Doctor failed: ${String(err)}`); }
  }));

  context.subscriptions.push(vscode.commands.registerCommand("secpolAudit.previewRemediation", async () => {
    const editor = vscode.window.activeTextEditor; const root = getWorkspaceRoot();
    if (!editor || !root || !policyDocument(editor.document)) {
      vscode.window.showWarningMessage("Open a QNX .secpol file first."); return;
    }
    try {
      const previewRaw = await runPython(["-c",
        "import json,sys; from secpol_audit.service import SecpolPlatformService; print(json.dumps(SecpolPlatformService(sys.argv[1]).preview_remediation(sys.argv[2])))",
        root, editor.document.uri.fsPath], root);
      const proposal = JSON.parse(previewRaw) as JsonObject;
      const unifiedDiff = typeof proposal.unified_diff === "string" ? proposal.unified_diff : "";
      if (!unifiedDiff.trim()) {
        vscode.window.showInformationMessage("No remediation diff is required; the policy is already clean or no safe edit was generated.");
        return;
      }
      const choice = await vscode.window.showWarningMessage(
        "Remediation is a proposal only. No policy file has been changed. Review the generated unified diff before applying anything.",
        { modal: true }, "Open diff");
      if (!choice) return;
      const diffDocument = await vscode.workspace.openTextDocument({ language: "diff", content: unifiedDiff });
      await vscode.window.showTextDocument(diffDocument, { viewColumn: vscode.ViewColumn.Beside, preview: false });
    } catch (err) { vscode.window.showErrorMessage(`Remediation preview failed: ${String(err)}`); }
  }));

  context.subscriptions.push(vscode.commands.registerCommand("secpolAudit.configureMcp", async () => {
    const root = getWorkspaceRoot() ?? ".";
    const snippet = JSON.stringify({ servers: { "secpol-audit": {
      type: "stdio", command: getPythonBin(), args: ["-m", "secpol_audit.mcp_server", "--workspace", root]
    } } }, null, 2);
    const doc = await vscode.workspace.openTextDocument({ content: snippet, language: "json" });
    await vscode.window.showTextDocument(doc);
  }));

  context.subscriptions.push(vscode.commands.registerCommand("secpolAudit.validateMcp", async () => {
    const root = getWorkspaceRoot();
    if (!root) { vscode.window.showWarningMessage("Open a workspace folder first."); return; }
    try {
      const stdout = await runPython(["-c",
        "import json,sys; from secpol_audit.mcp_server import SecpolMcpServer; s=SecpolMcpServer(sys.argv[1]); print(json.dumps(s.handle_request({'jsonrpc':'2.0','id':1,'method':'initialize','params':{}})))",
        root], root, 10000);
      vscode.window.showInformationMessage(`MCP protocol handler initialized: ${stdout.trim().slice(0, 120)}`);
    } catch (err) { vscode.window.showErrorMessage(`MCP validation failed: ${String(err)}`); }
  }));

  context.subscriptions.push(vscode.commands.registerCommand("secpolAudit.openCodelab", async () => {
    const root = getWorkspaceRoot(); if (!root) return;
    await vscode.env.openExternal(vscode.Uri.file(path.join(root, "docs", "codelab", "index.html")));
  }));

  void refreshActive();
}
export function deactivate(): void {
  // No background daemons to tear down.
}
