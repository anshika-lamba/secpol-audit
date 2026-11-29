#!/usr/bin/env python3
"""Generate web-dashboard/index.html directly from live SecpolPlatformService data (Part M & N)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from secpol_audit.service import SecpolPlatformService  # noqa: E402


def build_dashboard_payload(repo_root: Path) -> dict:
    svc = SecpolPlatformService(repo_root)
    manifest = svc.inspect_evidence_manifest()
    m3_blast = svc.analyze_blast_radius(
        "qnx_demo/mutants/M3_blast_escalate.secpol",
        ifs_path="qnx_demo/build_blast.ifs.in",
        log_path="evidence/blast/M3_blast_escalate.log",
        expected_probes_path="qnx_demo/blast_expected_probes.json",
        origin="ivi_ui_t",
    )
    m0_blast = svc.analyze_blast_radius(
        "qnx_demo/mutants/M0_blast_clean.secpol",
        ifs_path="qnx_demo/build_blast.ifs.in",
        log_path="evidence/blast/M0_blast_clean.log",
        expected_probes_path="qnx_demo/blast_expected_probes.json",
        origin="ivi_ui_t",
    )
    adas_vuln = svc.analyze_blast_radius(
        "qnx_demo/mutants/ADAS_12svc_blast.secpol",
        ifs_path="qnx_demo/build_adas_blast.ifs.in",
        log_path="evidence/adas_blast/ADAS_12svc_blast.log",
        expected_probes_path="qnx_demo/adas_expected_probes.json",
    )
    adas_fixed = svc.analyze_blast_radius(
        "qnx_demo/mutants/ADAS_12svc_fixed_blast.secpol",
        ifs_path="qnx_demo/build_adas_blast.ifs.in",
        log_path="evidence/adas_blast/ADAS_12svc_fixed_blast.log",
        expected_probes_path="qnx_demo/adas_expected_probes.json",
    )
    build_doc = svc.run_build_doctor(
        "qnx_demo/build_blast.ifs.in",
        secpol_path="qnx_demo/mutants/M3_blast_escalate.secpol",
    )
    remed = svc.preview_remediation("qnx_demo/mutants/M3_blast_escalate.secpol")
    ipc_deadlock = svc.analyze_ipc_scenario("circular_msgsend_deadlock")
    ipc_healthy = svc.analyze_ipc_scenario("qnx-adas-live")
    witness = svc.build_e2e_witness("ADAS_12svc_blast")
    target_mock = svc.inspect_target("qemu-m3-capture")

    return {
        "source_commit": manifest.get("source_commit"),
        "capture_date": manifest.get("capture_date"),
        "qnx_sdp_version": manifest.get("qnx_sdp_version"),
        "blast_targets": [
            {"id": "M3_blast_escalate", "label": "M3 Vulnerable (2-hop)", "completeness": m3_blast["completeness"]},
            {"id": "M0_blast_clean", "label": "M0 Remediated", "completeness": m0_blast["completeness"]},
            {"id": "ADAS_12svc_blast", "label": "12-Type ADAS Vulnerable", "completeness": adas_vuln["completeness"]},
            {"id": "ADAS_12svc_fixed_blast", "label": "12-Type ADAS Remediated", "completeness": adas_fixed["completeness"]},
        ],
        "m3_receipts": m3_blast["origins"]["ivi_ui_t"]["receipts"],
        "remediation": {
            "cut_edges": remed.get("cut_edges", []),
            "before_chains": remed.get("before_chains", []),
            "after_chains": remed.get("after_chains", []),
            "unified_diff": remed.get("unified_diff", ""),
        },
        "build_doctor": build_doc,
        "ipc": {"deadlock": ipc_deadlock, "healthy": ipc_healthy},
        "witness": witness,
        "target_mock": target_mock,
    }


HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>secpol-audit — QNX 8.0 Engineering Console</title>
<style>
:root {
  --bg: #0b0e14;
  --panel: #11161f;
  --panel-alt: #161d29;
  --border: #232c3b;
  --ink: #e6ebf2;
  --muted: #8b98ab;
  --pass: #10b981;
  --fail: #ef4444;
  --warn: #f59e0b;
  --info: #38bdf8;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--ink); font-family: var(--sans); font-size: 14px; line-height: 1.5; overflow-x: hidden; }
a { color: var(--info); text-decoration: none; }
a:hover { text-decoration: underline; }
.topbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 20px; border-bottom: 1px solid var(--border); background: var(--panel); }
.brand { display: flex; align-items: center; gap: 10px; font-weight: 600; letter-spacing: -0.01em; }
.brand-tag { font-family: var(--mono); font-size: 11px; padding: 2px 7px; border: 1px solid var(--border); border-radius: 4px; color: var(--muted); }
.nav-tabs { display: flex; flex-wrap: wrap; gap: 6px; padding: 10px 20px; border-bottom: 1px solid var(--border); background: var(--bg); }
.tab-btn { background: transparent; color: var(--muted); border: 1px solid transparent; padding: 6px 12px; border-radius: 5px; font-size: 13px; font-weight: 500; cursor: pointer; }
.tab-btn:hover { color: var(--ink); background: var(--panel); }
.tab-btn.active { color: var(--ink); background: var(--panel-alt); border-color: var(--border); }
.tab-btn:focus-visible { outline: 2px solid var(--info); outline-offset: 1px; }
.container { max-width: 1320px; margin: 0 auto; padding: 20px; }
.grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 12px; margin-bottom: 20px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 14px 16px; }
.card-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 6px; }
.card-val { font-family: var(--mono); font-size: 20px; font-weight: 600; }
.card-sub { font-size: 12px; color: var(--muted); margin-top: 4px; word-break: break-word; }
.badge { display: inline-block; font-family: var(--mono); font-size: 11px; font-weight: 600; padding: 2px 7px; border-radius: 4px; border: 1px solid transparent; }
.b-pass { color: #6ee7b7; background: rgba(16,185,129,0.12); border-color: rgba(16,185,129,0.3); }
.b-fail { color: #fca5a5; background: rgba(239,68,68,0.12); border-color: rgba(239,68,68,0.3); }
.b-warn { color: #fcd34d; background: rgba(245,158,11,0.12); border-color: rgba(245,158,11,0.3); }
.b-info { color: #7dd3fc; background: rgba(56,189,248,0.12); border-color: rgba(56,189,248,0.3); }
.section { display: none; }
.section.active { display: block; }
.table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: 6px; background: var(--panel); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); background: var(--panel-alt); }
tr:last-child td { border-bottom: none; }
code, pre { font-family: var(--mono); }
pre { background: #080b10; border: 1px solid var(--border); border-radius: 6px; padding: 12px; overflow-x: auto; font-size: 12px; line-height: 1.5; margin: 10px 0 0; }
.notice { padding: 10px 14px; border-left: 3px solid var(--warn); background: rgba(245,158,11,0.08); border-radius: 4px; font-size: 13px; margin-bottom: 16px; color: #fde68a; }
h2 { font-size: 16px; margin: 0 0 12px; font-weight: 600; }
@media (max-width: 640px) {
  .container { padding: 12px; }
  .topbar { padding: 12px; }
  .nav-tabs { padding: 8px 12px; }
}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <span>secpol-audit</span>
    <span class="brand-tag">QNX 8.0 Engineering Console</span>
  </div>
  <div style="display:flex;align-items:center;gap:10px;"><span id="api-mode-badge" class="badge b-info">OFFLINE SNAPSHOT</span><div id="commit-meta" style="font-family:var(--mono);font-size:12px;color:var(--muted);"></div></div>
</header>
<nav class="nav-tabs" role="tablist" aria-label="Platform Views">
  <button class="tab-btn active" role="tab" aria-selected="true" data-tab="overview">QNX 8.0 Evidence</button>
  <button class="tab-btn" role="tab" aria-selected="false" data-tab="remediation">Min-Cut Remediation</button>
  <button class="tab-btn" role="tab" aria-selected="false" data-tab="build-doctor">Build Doctor</button>
  <button class="tab-btn" role="tab" aria-selected="false" data-tab="ipc">IPC &amp; Deadlock</button>
  <button class="tab-btn" role="tab" aria-selected="false" data-tab="witness">Build Witness</button>
  <button class="tab-btn" role="tab" aria-selected="false" data-tab="target">QNX 8.0 Target Inspector</button>
</nav>
<main class="container">
  <section id="tab-overview" class="section active">
    <div class="grid-4" id="kpi-grid"></div>
    <h2>M3 Vulnerable Policy (`ivi_ui_t`) Correlated Evidence Receipts</h2>
    <div class="table-wrap"><table id="receipts-table"><thead><tr>
      <th>Receipt</th><th>Edge</th><th>Static</th><th>Syscall</th><th>Kernel Witness</th><th>State</th>
    </tr></thead><tbody></tbody></table></div>
  </section>

  <section id="tab-remediation" class="section">
    <h2>Deterministic Weighted Min-Cut Remediation (`M3_blast_escalate.secpol`)</h2>
    <div id="remed-summary" class="grid-4"></div>
    <div class="card"><div class="card-label">Unified Diff (Preview Only — No Files Modified)</div><pre id="remed-diff"></pre></div>
  </section>

  <section id="tab-build-doctor" class="section">
    <h2>QNX Build Doctor (`qnx_demo/build_blast.ifs.in`)</h2>
    <div id="bd-summary" class="grid-4"></div>
    <div class="table-wrap"><table id="bd-table"><thead><tr>
      <th>Rule</th><th>Severity</th><th>Category</th><th>Line</th><th>Message</th>
    </tr></thead><tbody></tbody></table></div>
  </section>

  <section id="tab-ipc" class="section">
    <h2>IPC Wait-For Topology &amp; Tarjan SCC Deadlock Analysis</h2>
    <div id="ipc-disclaimer" class="notice"></div>
    <div id="ipc-grid" class="grid-4"></div>
  </section>

  <section id="tab-witness" class="section">
    <h2>Append-Only SHA-256 Build Witness Chain</h2>
    <div id="witness-disclaimer" class="notice"></div>
    <div id="witness-meta" class="grid-4"></div>
    <div class="table-wrap"><table id="witness-table"><thead><tr>
      <th>Seq</th><th>UTC Timestamp</th><th>Event Type</th><th>Event Hash (Prefix)</th>
    </tr></thead><tbody></tbody></table></div>
  </section>

  <section id="tab-target" class="section">
    <div class="notice"><strong>QNX 8.0 QEMU CAPTURE MODE:</strong> Processes and security types below are parsed directly from live QNX 8.0 <code>pidin</code> + <code>SECPOLEV_JSON</code> telemetry (<code>M3_blast_escalate.log</code>). Unobserved CPU/memory counters remain <code>null</code>.</div>
    <div class="table-wrap"><table id="target-table"><thead><tr>
      <th>PID</th><th>Process</th><th>Security Type</th><th>Threads</th><th>Priority / Sched</th><th>State</th>
    </tr></thead><tbody></tbody></table></div>
  </section>
</main>
<script>
const DATA = __DASHBOARD_JSON__;
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
}

document.getElementById("commit-meta").textContent =
  `QNX 8.0 QEMU · commit ${(DATA.source_commit || "unknown").slice(0, 12)} · ${DATA.capture_date || ""}`;

// 1. Overview KPIs
const kpiGrid = document.getElementById("kpi-grid");
DATA.blast_targets.forEach(t => {
  const c = t.completeness;
  const ok = c.result === "COMPLETE";
  kpiGrid.innerHTML += `<div class="card">
    <div class="card-label">${esc(t.label)}</div>
    <div class="card-val">${c.probes_completed}/${c.probes_total} <span class="badge ${ok ? "b-pass" : "b-warn"}">${esc(c.result)}</span></div>
    <div class="card-sub">policy_id=<code>${esc(c.kernel_policy_id)}</code> · dropped=${c.dropped_events} · mismatches=${c.mismatches}</div>
  </div>`;
});

const rBody = document.querySelector("#receipts-table tbody");
DATA.m3_receipts.forEach(r => {
  const badge = r.evidence_state === "OBSERVED_AND_CORRELATED" ? "b-pass" : "b-info";
  rBody.innerHTML += `<tr>
    <td><code>${esc(r.receipt_id)}</code></td>
    <td><code>${esc(r.origin)} --${esc(r.op)}--&gt; ${esc(r.target)}</code></td>
    <td>${esc(r.static_prediction)}</td>
    <td>${r.syscall_outcome ? esc(r.syscall_outcome + " (errno=" + r.syscall_errno + ")") : "not-probed"}</td>
    <td>${r.kernel_witness_verdict ? esc(r.kernel_witness_verdict) : "unobservable"}</td>
    <td><span class="badge ${badge}">${esc(r.evidence_state)}</span></td>
  </tr>`;
});

// 2. Remediation
document.getElementById("remed-summary").innerHTML = `
  <div class="card"><div class="card-label">Before Escalation Chains</div><div class="card-val">${DATA.remediation.before_chains.length}</div></div>
  <div class="card"><div class="card-label">Cut Edges Selected</div><div class="card-val">${DATA.remediation.cut_edges.length}</div></div>
  <div class="card"><div class="card-label">After Escalation Chains</div><div class="card-val">${DATA.remediation.after_chains.length}</div></div>
`;
document.getElementById("remed-diff").textContent = DATA.remediation.unified_diff || "(no diff)";

// 3. Build Doctor
const bd = DATA.build_doctor;
document.getElementById("bd-summary").innerHTML = `
  <div class="card"><div class="card-label">Status</div><div class="card-val"><span class="badge ${bd.summary.status === "PASS" ? "b-pass" : "b-fail"}">${esc(bd.summary.status)}</span></div></div>
  <div class="card"><div class="card-label">Errors</div><div class="card-val">${bd.summary.errors}</div></div>
  <div class="card"><div class="card-label">Warnings</div><div class="card-val">${bd.summary.warnings}</div></div>
  <div class="card"><div class="card-label">Sections</div><div class="card-val">${bd.sections_found.length}</div></div>
`;
const bdBody = document.querySelector("#bd-table tbody");
bd.diagnostics.forEach(d => {
  const cls = d.severity === "ERROR" ? "b-fail" : (d.severity === "WARNING" ? "b-warn" : "b-info");
  bdBody.innerHTML += `<tr>
    <td><code>${esc(d.rule_id)}</code></td>
    <td><span class="badge ${cls}">${esc(d.severity)}</span></td>
    <td><code>${esc(d.category)}</code></td>
    <td>${d.line}</td>
    <td>${esc(d.message)}</td>
  </tr>`;
});

// 4. IPC
document.getElementById("ipc-disclaimer").textContent = DATA.ipc.deadlock.disclaimer;
document.getElementById("ipc-grid").innerHTML = `
  <div class="card">
    <div class="card-label">Scenario: circular_msgsend_deadlock</div>
    <div class="card-val"><span class="badge b-fail">DEADLOCK CANDIDATE</span></div>
    <div class="card-sub">${esc(DATA.ipc.deadlock.deadlock_candidates[0]?.explanation || "")}</div>
  </div>
  <div class="card">
    <div class="card-label">Live QNX 8.0 Capture: ADAS_12svc_blast.log</div>
    <div class="card-val"><span class="badge b-pass">NO CYCLE</span></div>
    <div class="card-sub">Nodes: ${DATA.ipc.healthy.node_count} · Edges: ${DATA.ipc.healthy.edge_count}</div>
  </div>
`;

// 5. Build Witness
const w = DATA.witness;
document.getElementById("witness-disclaimer").textContent = w.disclaimer;
document.getElementById("witness-meta").innerHTML = `
  <div class="card"><div class="card-label">Chain Integrity</div><div class="card-val"><span class="badge ${w.chain_valid ? "b-pass" : "b-fail"}">${w.chain_valid ? "VALID" : "INVALID"}</span></div></div>
  <div class="card"><div class="card-label">Human Review</div><div class="card-val"><span class="badge b-warn">${esc(w.review.state)}</span></div></div>
  <div class="card"><div class="card-label">Recorded Events</div><div class="card-val">${w.events.length}</div></div>
  <div class="card"><div class="card-label">Head SHA-256</div><div class="card-val" style="font-size:13px">${esc(w.head_hash.slice(0, 16))}...</div></div>
`;
const wBody = document.querySelector("#witness-table tbody");
w.events.forEach(ev => {
  wBody.innerHTML += `<tr><td>${ev.seq}</td><td><code>${esc(ev.timestamp_utc)}</code></td><td><code>${esc(ev.event_type)}</code></td><td><code>${esc(ev.event_hash.slice(0, 16))}</code></td></tr>`;
});

// 6. Mock Target
const tBody = document.querySelector("#target-table tbody");
DATA.target_mock.processes.forEach(p => {
  tBody.innerHTML += `<tr>
    <td><code>${p.pid}</code></td>
    <td><code>${esc(p.name)}</code></td>
    <td><code>${esc(p.secpol_type || "untyped")}</code></td>
    <td>${p.threads ?? "—"}</td>
    <td>${p.priority != null ? p.priority + " / " + esc(p.scheduling) : "—"}</td>
    <td><span class="badge b-info">${esc(p.state || "—")}</span></td>
  </tr>`;
});

// Auto-detect live FastAPI backend when served via secpol-audit-web
if (location.protocol.startsWith("http")) {
  fetch("/api/health").then(r => r.ok ? r.json() : null).then(j => {
    if (j && j.mode === "LIVE_API") {
      const b = document.getElementById("api-mode-badge");
      b.textContent = "LIVE API";
      b.className = "badge b-pass";
    }
  }).catch(() => {});
}

// Tab switching
document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach(b => { b.classList.remove("active"); b.setAttribute("aria-selected", "false"); });
    document.querySelectorAll(".section").forEach(s => s.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
});
</script>
</body>
</html>
"""


def main() -> int:
    payload = build_dashboard_payload(REPO_ROOT)
    out_dir = REPO_ROOT / "web-dashboard"
    out_dir.mkdir(parents=True, exist_ok=True)
    html_out = HTML_TEMPLATE.replace("__DASHBOARD_JSON__", json.dumps(payload, separators=(",", ":")))
    (out_dir / "index.html").write_text(html_out, encoding="utf-8")
    print(f"Generated {out_dir / 'index.html'} ({len(html_out)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
