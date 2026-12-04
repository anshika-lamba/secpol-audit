"""Single-file offline Concentric Blast-Radius HTML/SVG Explorer for `secpol-audit blast`.

Zero external URLs (`http://` / `https://`), zero external fonts/CDNs, 100% deterministic.
"""

from __future__ import annotations

import html
import json
from typing import Any

from secpol_audit.blast import BlastReport


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for embedding inside an inline `<script>` tag."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")


def render_blast_html(
    report: BlastReport | dict[str, Any],
    *,
    after_report: BlastReport | dict[str, Any] | None = None,
    scenario_pairs: list[dict[str, Any]] | None = None,
) -> str:
    """Render an offline blast explorer, optionally with named before/after scenario pairs."""
    before_payload = report.to_dict() if isinstance(report, BlastReport) else report
    after_payload = (
        after_report.to_dict()
        if isinstance(after_report, BlastReport)
        else after_report
    )
    if scenario_pairs:
        before_payload = scenario_pairs[0]["before"]
        after_payload = scenario_pairs[0].get("after")

    comp = before_payload["completeness"]
    short_hash = str(comp.get("policy_hash", ""))[:12]
    result = comp.get("result", "PARTIAL")
    comp_cls = (
        "pill-emerald"
        if result == "COMPLETE"
        else ("pill-crimson" if result == "MISMATCH" else "pill-amber")
    )
    comp_label = f"{result} · dropped={comp.get('dropped_events', 0)}"

    has_diff_attr = "true" if after_payload is not None else "false"
    data_blob = _safe_json_for_script(
        {
            "before": before_payload,
            "after": after_payload,
            "scenarios": scenario_pairs or [],
        }
    )

    policy_label = (
        report.policy_path
        if isinstance(report, BlastReport)
        else report.get("policy", report.get("policy_path", "scenario evidence"))
    )
    page_title = html.escape(f"secpol-audit blast — {policy_label}")
    target_badge = html.escape(str(comp.get("target", "QNX target")))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{page_title}</title>
<style>
  :root {{
    --bg: #090D16;
    --surface: #0F1623;
    --surface-2: #131C2E;
    --border: #1E293B;
    --grid: #182235;
    --text: #E2E8F0;
    --text-muted: #94A3B8;
    --text-dim: #64748B;
    --crimson: #F43F5E;
    --crimson-bg: rgba(244, 63, 94, 0.12);
    --amber: #F59E0B;
    --amber-bg: rgba(245, 158, 11, 0.12);
    --emerald: #10B981;
    --emerald-bg: rgba(16, 185, 129, 0.12);
    --slate: #64748B;
    --slate-bg: rgba(100, 116, 139, 0.14);
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
    --mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  }}
  * {{ box-sizing: border-box; }}
  html, body {{
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 13px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }}
  .mono {{
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
  }}

  /* 1. Top Command Bar */
  .topbar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 20px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
  }}
  .brand-group {{
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }}
  .brand {{
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-weight: 600;
    font-size: 14px;
    letter-spacing: -0.01em;
    color: #F8FAFC;
  }}
  .brand-dot {{
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--crimson);
    box-shadow: 0 0 0 3px var(--crimson-bg);
  }}
  .chip {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 9px;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
  }}
  .pill-emerald {{
    border-color: rgba(16, 185, 129, 0.38);
    background: var(--emerald-bg);
    color: var(--emerald);
  }}
  .pill-amber {{
    border-color: rgba(245, 158, 11, 0.38);
    background: var(--amber-bg);
    color: var(--amber);
  }}
  .pill-crimson {{
    border-color: rgba(244, 63, 94, 0.42);
    background: var(--crimson-bg);
    color: var(--crimson);
  }}
  .pill-slate {{
    border-color: rgba(100, 116, 139, 0.38);
    background: var(--slate-bg);
    color: #CBD5E1;
  }}

  .shell {{
    max-width: 1480px;
    margin: 0 auto;
    padding: 16px 20px 28px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }}

  /* 2. KPI Strip */
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
  }}
  .kpi-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }}
  .kpi-label {{
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-dim);
    font-weight: 600;
  }}
  .kpi-value {{
    font-size: 22px;
    font-weight: 600;
    color: #F8FAFC;
    line-height: 1.2;
  }}
  .kpi-sub {{
    font-size: 11px;
    color: var(--text-muted);
  }}

  /* 3. Main Split Workspace (65% Left / 35% Right) */
  .workspace {{
    display: grid;
    grid-template-columns: minmax(0, 1.85fr) minmax(320px, 1fr);
    gap: 14px;
    align-items: stretch;
  }}
  .panel {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }}
  .panel-header {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    background: rgba(19, 28, 46, 0.55);
    flex-wrap: wrap;
  }}
  .panel-title {{
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.02em;
    color: #F1F5F9;
  }}

  /* Origin selector & segmented diff toggle */
  .controls-bar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
  }}
  .pill-row {{
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }}
  .origin-pill {{
    appearance: none;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text-muted);
    font-family: var(--mono);
    font-size: 11px;
    padding: 4px 10px;
    border-radius: 999px;
    cursor: pointer;
    transition: border-color 200ms ease, color 200ms ease, background 200ms ease;
  }}
  .origin-pill:hover {{
    border-color: #334155;
    color: #F8FAFC;
  }}
  .origin-pill.active {{
    border-color: var(--crimson);
    background: var(--crimson-bg);
    color: #FFE4E6;
  }}
  .origin-pill.has-sink::after {{
    content: "";
    display: inline-block;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--crimson);
    margin-left: 6px;
    vertical-align: middle;
  }}
  .seg-toggle {{
    display: inline-flex;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 2px;
  }}
  .seg-btn {{
    appearance: none;
    border: 0;
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    padding: 3px 10px;
    border-radius: 4px;
    cursor: pointer;
    transition: background 200ms ease, color 200ms ease;
  }}
  .seg-btn.active {{
    background: var(--surface-2);
    color: #F8FAFC;
  }}

  /* Hop-by-hop attack-path map */
  .radar-wrap {{
    position: relative;
    padding: 12px;
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 520px;
    overflow-x: auto;
    background: linear-gradient(180deg, #0D1526 0%, #090D16 100%);
  }}
  #blast-svg {{
    width: 100%;
    min-width: 760px;
    max-width: 1100px;
    height: auto;
    display: block;
    user-select: none;
  }}
  .hop-lane {{
    fill: rgba(148,163,184,.025);
    stroke: rgba(148,163,184,.10);
    stroke-width: 1;
  }}
  .hop-lane-0 {{ fill: rgba(245,158,11,.055); stroke: rgba(245,158,11,.20); }}
  .hop-lane-3 {{ fill: rgba(244,63,94,.035); stroke: rgba(244,63,94,.16); stroke-dasharray: 5 5; }}
  .hop-heading {{ fill: #CBD5E1; font: 700 10px var(--mono); letter-spacing: .08em; }}
  .hop-count {{ fill: #64748B; font: 9px var(--mono); }}
  .radar-ring {{
    fill: none;
    stroke: var(--grid);
    stroke-width: 1;
  }}
  .radar-ring-sink {{
    stroke: rgba(244, 63, 94, 0.24);
    stroke-dasharray: 4 4;
  }}
  .ring-caption {{
    fill: var(--text-dim);
    font-size: 10px;
    font-family: var(--mono);
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }}
  .edge-path {{
    fill: none;
    cursor: pointer;
    transition: opacity 200ms ease, stroke-width 200ms ease;
  }}
  .edge-escalation {{
    stroke: var(--crimson);
    stroke-width: 2;
  }}
  .edge-review {{
    stroke: var(--slate);
    stroke-width: 1.5;
    stroke-dasharray: 5 4;
  }}
  .edge-path:hover, .edge-path.selected {{
    stroke-width: 3;
    opacity: 1;
  }}
  .node-group {{
    cursor: pointer;
    transition: transform 200ms ease, opacity 200ms ease;
  }}
  .node-pill {{
    fill: var(--surface);
    stroke: var(--border);
    stroke-width: 1.25;
    transition: stroke 200ms ease, fill 200ms ease;
  }}
  .node-group:hover .node-pill, .node-group.selected .node-pill {{
    stroke: #F8FAFC;
    fill: #172136;
  }}
  .node-ring-0 .node-pill {{
    stroke: var(--amber);
    fill: #1A1710;
  }}
  .node-ring-2 .node-pill {{
    stroke: rgba(245, 158, 11, 0.65);
  }}
  .node-ring-3 .node-pill {{
    stroke: var(--crimson);
    fill: #1D1018;
  }}
  .node-label {{
    fill: #F1F5F9;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 600;
  }}
  .node-sub {{
    fill: var(--text-muted);
    font-family: var(--mono);
    font-size: 9px;
  }}

  .legend-bar {{
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 8px 14px;
    border-top: 1px solid var(--border);
    font-size: 11px;
    color: var(--text-muted);
    flex-wrap: wrap;
  }}
  .legend-item {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }}
  .swatch-line {{
    width: 16px;
    height: 2px;
    display: inline-block;
  }}

  /* Right Evidence Inspector */
  .inspector-body {{
    padding: 14px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    flex: 1;
  }}
  .receipt-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
  }}
  .receipt-table th {{
    text-align: left;
    color: var(--text-dim);
    font-weight: 500;
    padding: 6px 8px 6px 0;
    border-bottom: 1px solid var(--border);
    width: 42%;
    vertical-align: top;
  }}
  .receipt-table td {{
    padding: 6px 0;
    border-bottom: 1px solid var(--border);
    color: #F1F5F9;
    word-break: break-word;
  }}
  .terminal-box {{
    background: #060910;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    font-family: var(--mono);
    font-size: 11px;
    line-height: 1.55;
    color: #CBD5E1;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
  }}
  .term-label {{
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-dim);
    margin-bottom: 6px;
    display: block;
  }}
  .term-ln {{
    color: var(--text-dim);
    margin-right: 8px;
    user-select: none;
  }}

  /* Bottom Collapsible Full Evidence Matrix */
  details.matrix-panel {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }}
  details.matrix-panel > summary {{
    list-style: none;
    cursor: pointer;
    padding: 11px 14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: rgba(19, 28, 46, 0.55);
    border-bottom: 1px solid var(--border);
    font-weight: 600;
    font-size: 12px;
    color: #F1F5F9;
  }}
  details.matrix-panel > summary::-webkit-details-marker {{ display: none; }}
  .matrix-controls {{
    padding: 10px 14px;
    display: flex;
    align-items: center;
    gap: 6px;
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
  }}
  .filter-pill {{
    appearance: none;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text-muted);
    font-size: 11px;
    padding: 3px 10px;
    border-radius: 999px;
    cursor: pointer;
  }}
  .filter-pill.active {{
    border-color: #475569;
    background: var(--surface-2);
    color: #F8FAFC;
  }}
  .matrix-scroll {{
    overflow-x: auto;
  }}
  table.matrix {{
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
  }}
  table.matrix th {{
    text-align: left;
    padding: 8px 12px;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-dim);
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }}
  table.matrix td {{
    padding: 8px 12px;
    border-bottom: 1px solid rgba(30, 41, 59, 0.65);
    white-space: nowrap;
  }}
  table.matrix tbody tr {{
    cursor: pointer;
    transition: background 150ms ease;
  }}
  table.matrix tbody tr:hover {{
    background: rgba(30, 41, 59, 0.45);
  }}

  @media (max-width: 1024px) {{
    .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .workspace {{ grid-template-columns: 1fr; }}
  }}
  :root {{
    color-scheme: dark;
    --bg: #080b0e;
    --surface: #10171c;
    --surface-2: #141e24;
    --border: rgba(225,239,235,.13);
    --grid: rgba(225,239,235,.055);
    --text: #edf3f0;
    --text-muted: #9aa9a3;
    --text-dim: #71817b;
    --crimson: #ff8179;
    --crimson-bg: rgba(255,129,121,.11);
    --amber: #f1bd72;
    --amber-bg: rgba(241,189,114,.11);
    --emerald: #c7ee78;
    --emerald-bg: rgba(199,238,120,.11);
    --slate: #71817b;
    --slate-bg: rgba(113,129,123,.12);
    --sans: Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;
    --mono: ui-monospace,SFMono-Regular,Consolas,monospace;
  }}
  .topbar {{ background:rgba(8,11,14,.96); padding:10px clamp(16px,3vw,36px); min-height:66px; }}
  .brand-dot {{ background:var(--emerald); box-shadow:0 0 0 4px rgba(199,238,120,.1); }}
  .product-nav {{ display:flex; align-items:center; gap:5px; flex-wrap:wrap; }}
  .product-nav a {{ color:var(--text-muted); font-size:11px; text-decoration:none; padding:7px 9px; border:1px solid transparent; border-radius:7px; white-space:nowrap; }}
  .product-nav a:hover,.product-nav a:focus-visible {{ color:var(--emerald); border-color:var(--border); background:var(--surface-2); outline:none; }}
  .scenario-row {{ display:flex; align-items:center; gap:7px; flex-wrap:wrap; padding:10px 14px; border-bottom:1px solid var(--border); }}
  .scenario-pill {{ border:1px solid var(--border); background:var(--bg); color:var(--text-muted); border-radius:7px; padding:6px 10px; font:11px var(--sans); cursor:pointer; }}
  .scenario-pill.active {{ border-color:rgba(199,238,120,.35); background:rgba(199,238,120,.08); color:var(--emerald); }}
  .scenario-label {{ color:var(--text-dim); font:10px var(--mono); letter-spacing:.08em; text-transform:uppercase; margin-right:3px; }}
  button:focus-visible,a:focus-visible,.edge-path:focus-visible,.node-group:focus-visible {{ outline:2px solid var(--emerald); outline-offset:3px; }}
  .edge-path:focus-visible {{ filter:drop-shadow(0 0 3px var(--emerald)); }}
  .node-group:focus-visible .node-pill {{ stroke:var(--emerald); stroke-width:2.5; }}
  @media(max-width:760px) {{
    .topbar {{ align-items:stretch; gap:10px; padding:12px; }}
    .brand-group {{ width:100%; gap:8px; }}
    #chip-completeness {{ align-self:flex-start; max-width:100%; white-space:normal; overflow-wrap:anywhere; }}
    .product-nav {{ width:100%; display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:4px; }}
    .product-nav a {{ min-width:0; text-align:center; padding:8px 4px; font-size:10px; }}
    .shell {{ padding:12px 10px 22px; gap:10px; }}
    .kpi-grid {{ grid-template-columns:repeat(2,minmax(0,1fr)); gap:7px; }}
    .kpi-card {{ min-width:0; padding:10px; }}
    .kpi-label {{ font-size:9px; letter-spacing:.04em; }}
    .kpi-value {{ font-size:19px; overflow-wrap:anywhere; }}
    .kpi-sub {{ font-size:10px; overflow-wrap:anywhere; }}
    .workspace {{ grid-template-columns:minmax(0,1fr); gap:10px; min-width:0; }}
    .panel {{ min-width:0; }}
    .controls-bar {{ align-items:stretch; flex-direction:column; gap:8px; padding:10px; }}
    .scenario-row {{ padding:0 0 8px; }}
    .scenario-pill {{ min-height:34px; padding:7px 9px; }}
    .pill-row {{ gap:5px; }}
    .origin-pill {{ max-width:100%; overflow-wrap:anywhere; font-size:10px; }}
    .seg-toggle {{ align-self:flex-start; }}
    .seg-btn {{ min-height:32px; padding:6px 14px; }}
    .radar-wrap {{ min-height:260px; padding:4px; overflow:hidden; }}
    #blast-svg {{ width:100%; max-width:100%; }}
    .legend-bar {{ gap:9px; padding:9px 10px; font-size:10px; }}
    .legend-item {{ max-width:100%; overflow-wrap:anywhere; }}
    .inspector-body {{ padding:10px; gap:10px; }}
    .receipt-table {{ table-layout:fixed; font-size:11px; }}
    .receipt-table th {{ width:38%; padding-right:6px; }}
    .receipt-table td {{ overflow-wrap:anywhere; }}
    .terminal-box {{ font-size:10px; padding:9px; }}
    details.matrix-panel > summary {{ gap:8px; }}
    .matrix-controls {{ padding:9px 10px; }}
    .filter-pill {{ min-height:32px; padding:6px 10px; }}
    .matrix-scroll {{ max-width:100%; overscroll-behavior-x:contain; }}
  }}
  @media(max-width:380px) {{
    .brand-group {{ gap:6px; }}
    .brand {{ font-size:13px; }}
    .chip {{ font-size:9px; padding:3px 6px; }}
    .kpi-value {{ font-size:17px; }}
    .scenario-pill {{ font-size:10px; padding-inline:7px; }}
  }}


  .explainer{{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(260px,.9fr);gap:14px 28px;align-items:center;padding:24px 26px;margin-bottom:4px;border:1px solid rgba(148,163,184,.22);border-radius:14px;background:linear-gradient(120deg,#15243a,#0f1623 62%)}}
  .explainer .eyebrow{{color:#a3e6bd;font-size:10px;letter-spacing:.12em;text-transform:uppercase}}
  .explainer h1{{margin:8px 0 9px;color:#f8fafc;font-size:clamp(25px,3vw,36px);line-height:1.08;letter-spacing:-.045em}}
  .explainer-copy p{{max-width:760px;margin:0;color:#cbd5e1;font-size:13px;line-height:1.7}}
  .explainer-steps{{display:grid;gap:9px;margin:0;padding:0;list-style:none}}
  .explainer-steps li{{display:grid;grid-template-columns:30px 1fr;gap:9px;align-items:start;color:#cbd5e1;font-size:12px}}
  .explainer-steps b{{color:#a3e6bd;font:700 11px var(--mono)}}
  .explainer-note{{grid-column:1/-1;margin:0;padding-top:12px;border-top:1px solid rgba(203,213,225,.14);color:#aab8c8;font-size:11px;line-height:1.6}}
  .explainer-note strong{{color:#f8fafc}}
  @media(max-width:760px){{.explainer{{grid-template-columns:1fr;padding:19px}}.explainer-note{{grid-column:auto}}}}

</style>
</head>
<body>

<header class="topbar">
  <div class="brand-group">
    <a class="brand brand-link" href="./"><span class="brand-dot"></span>secpol-audit</a>
    <span class="chip">{target_badge}</span>
    <span class="chip mono" id="chip-hash">sha256:{short_hash}</span>
  </div>
  <span class="chip mono {comp_cls}" id="chip-completeness">{html.escape(comp_label)}</span>
  <nav class="product-nav" aria-label="Product navigation"><a href="./">Overview</a><a href="./workbench.html">Workbench</a><a href="./blast-explorer.html" aria-current="page">Blast explorer</a><a href="./codelab/">Codelab</a><a href="./technical-brief.html">Technical brief</a><a href="./integrations.html">Integrations</a></nav>
</header>

<main class="shell">
  <section class="explainer" aria-labelledby="explainer-title">
    <div class="explainer-copy">
      <span class="eyebrow">Start here / QNX 8.0 evidence replay</span>
      <h1 id="explainer-title">What can this process reach?</h1>
      <p>Select a scenario, then select the compromised origin. Each ring is a reachable security type; each connection is a policy relationship. Choose a node or edge to inspect its source rule, syscall result and kernel-event witness.</p>
    </div>
    <ol class="explainer-steps">
      <li><b>01</b><span>Choose <strong>M3 · Vulnerable</strong> to inspect the unsafe path.</span></li>
      <li><b>02</b><span>Select a ring or arrow to open its evidence receipt.</span></li>
      <li><b>03</b><span>Switch to <strong>M0 · Remediated</strong> to compare the hardened result.</span></li>
    </ol>
    <p class="explainer-note"><strong>Read the evidence correctly:</strong> static reachability is a prediction; a syscall is an operation result; a correlated kernel event is an independent witness. They are not interchangeable.</p>
  </section>
  <section class="kpi-grid" aria-label="Blast Radius Metrics">
    <div class="kpi-card">
      <span class="kpi-label">Reachable Types</span>
      <span class="kpi-value mono" id="kpi-reachable">0</span>
      <span class="kpi-sub" id="kpi-reachable-sub">from active origin</span>
    </div>
    <div class="kpi-card">
      <span class="kpi-label">Confirmed Syscalls</span>
      <span class="kpi-value mono" id="kpi-syscalls">0</span>
      <span class="kpi-sub" id="kpi-syscalls-sub">KPROBE_JSON completed</span>
    </div>
    <div class="kpi-card">
      <span class="kpi-label">Kernel-Correlated Events</span>
      <span class="kpi-value mono" id="kpi-correlated">0</span>
      <span class="kpi-sub" id="kpi-correlated-sub">SECPOLEV_JSON witnessed</span>
    </div>
    <div class="kpi-card">
      <span class="kpi-label">Dropped Trace Events</span>
      <span class="kpi-value mono" id="kpi-dropped">0</span>
      <span class="kpi-sub" id="kpi-dropped-sub">secpolev_get_dropped_count()</span>
    </div>
  </section>

  <section class="workspace">
    <div class="panel">
      <div class="controls-bar">
        <div class="scenario-row" id="scenario-pills" role="group" aria-label="Blast scenario"></div>
        <div class="pill-row" id="origin-pills" role="tablist" aria-label="Compromised Origin Type"></div>
        <div class="seg-toggle" id="diff-toggle" style="display:none;" data-has-diff="{has_diff_attr}">
          <button type="button" class="seg-btn active" data-mode="before">Before</button>
          <button type="button" class="seg-btn" data-mode="after">After</button>
        </div>
      </div>
      <div class="radar-wrap">
        <svg id="blast-svg" viewBox="0 0 1100 620" role="img" aria-label="Hop-by-hop blast radius diagram"></svg>
      </div>
      <div class="legend-bar">
        <span class="legend-item"><span class="swatch-line" style="background:#F43F5E;"></span>Escalation (settypeid / derive_type)</span>
        <span class="legend-item"><span class="swatch-line" style="border-top:2px dashed #64748B;"></span>Review-Only IPC (channel_connect)</span>
        <span class="legend-item"><span class="chip pill-emerald" style="padding:1px 6px;">OBSERVED_AND_CORRELATED</span></span>
        <span class="legend-item"><span class="chip pill-amber" style="padding:1px 6px;">SYSCALL_ONLY_UNOBSERVABLE</span></span>
        <span class="legend-item"><span class="chip pill-slate" style="padding:1px 6px;">STATIC_ONLY</span></span>
      </div>
    </div>

    <aside class="panel" aria-label="3-Way Evidence Receipt Drawer">
      <div class="panel-header">
        <span class="panel-title">3-Way Evidence Receipt</span>
        <span class="chip mono pill-slate" id="drawer-id">SELECT NODE / EDGE</span>
      </div>
      <div class="inspector-body" id="inspector-body">
        <table class="receipt-table">
          <tbody>
            <tr><th>Origin</th><td class="mono" id="rec-origin">-</td></tr>
            <tr><th>Mechanism</th><td class="mono" id="rec-op">-</td></tr>
            <tr><th>Destination</th><td class="mono" id="rec-target">-</td></tr>
            <tr><th>Hop / Ring</th><td class="mono" id="rec-hop">-</td></tr>
            <tr><th>Static Prediction</th><td class="mono" id="rec-static">-</td></tr>
            <tr><th>Syscall (KPROBE_JSON)</th><td class="mono" id="rec-syscall">-</td></tr>
            <tr><th>Kernel Witness (SECPOLEV)</th><td class="mono" id="rec-witness">-</td></tr>
            <tr><th>Evidence State</th><td id="rec-state">-</td></tr>
          </tbody>
        </table>
        <div class="terminal-box" id="rec-terminal">
          <span class="term-label">Verbatim QEMU Serial Log Lines</span>
          <div id="rec-log-lines">Click any ring node, arrow, or matrix row to inspect exact serial evidence.</div>
        </div>
      </div>
    </aside>
  </section>

  <details class="matrix-panel" open>
    <summary>
      <span>Full Evidence Matrix</span>
      <span class="chip mono" id="matrix-count">0 rows</span>
    </summary>
    <div class="matrix-controls" id="matrix-filters">
      <button type="button" class="filter-pill active" data-filter="all">All</button>
      <button type="button" class="filter-pill" data-filter="escalation">Escalation</button>
      <button type="button" class="filter-pill" data-filter="correlated">Correlated</button>
      <button type="button" class="filter-pill" data-filter="denied">Denied</button>
    </div>
    <div class="matrix-scroll">
      <table class="matrix">
        <thead>
          <tr>
            <th>ID</th>
            <th>Origin</th>
            <th>Mechanism</th>
            <th>Target</th>
            <th>Hop</th>
            <th>Static</th>
            <th>Syscall</th>
            <th>Kernel Witness</th>
            <th>Evidence State</th>
          </tr>
        </thead>
        <tbody id="matrix-tbody"></tbody>
      </table>
    </div>
  </details>
</main>

<script>
const BLAST_DATA = {data_blob};

let activeMode = "before";
let activeScenario = BLAST_DATA.scenarios?.[0]?.id || "";
let activeOrigin = (BLAST_DATA.scenarios?.[0]?.before || BLAST_DATA.before).selected_origin || "";
let activeFilter = "all";
let selectedReceiptId = null;

function activeScenarioPair() {{
  return BLAST_DATA.scenarios?.find((item) => item.id === activeScenario) || null;
}}

function activeReport() {{
  const pair = activeScenarioPair();
  if (pair) return activeMode === "after" && pair.after ? pair.after : pair.before;
  if (activeMode === "after" && BLAST_DATA.after) return BLAST_DATA.after;
  return BLAST_DATA.before;
}}

function renderScenarioPills() {{
  const wrap = document.getElementById("scenario-pills");
  const scenarios = BLAST_DATA.scenarios || [];
  wrap.innerHTML = "";
  if (!scenarios.length) return;
  const label = document.createElement("span");
  label.className = "scenario-label";
  label.textContent = "Scenario";
  wrap.appendChild(label);
  for (const item of scenarios) {{
    const button = document.createElement("button");
    button.type = "button";
    button.className = "scenario-pill" + (item.id === activeScenario ? " active" : "");
    button.textContent = item.label;
    button.setAttribute("aria-pressed", item.id === activeScenario ? "true" : "false");
    button.addEventListener("click", () => {{
      activeScenario = item.id;
      activeMode = "before";
      selectedReceiptId = null;
      diffToggle.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.mode === "before"));
      renderAll();
    }});
    wrap.appendChild(button);
  }}
}}

function escapeHtml(s) {{
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}}

function statePillHtml(state) {{
  let cls = "pill-slate";
  if (state === "OBSERVED_AND_CORRELATED") cls = "pill-emerald";
  else if (state === "SYSCALL_ONLY_UNOBSERVABLE") cls = "pill-amber";
  return `<span class="chip mono ${{cls}}" style="padding:2px 7px;">${{escapeHtml(state)}}</span>`;
}}

function outcomeBadge(val) {{
  if (!val) return '<span style="color:#64748B;">not probed</span>';
  if (["ALLOW", "OK"].includes(val)) return `<span style="color:var(--emerald);font-weight:650;">${{escapeHtml(val)}}</span>`;
  if (["DENY", "DENY_POLICY", "DENY_ABILITY", "CONTRADICTED"].includes(val)) return `<span style="color:var(--crimson);font-weight:650;">${{escapeHtml(val)}}</span>`;
  if (["INCONCLUSIVE", "SETUP_FAILURE", "UNOBSERVABLE"].includes(val)) return `<span style="color:var(--amber);font-weight:650;">${{escapeHtml(val)}}</span>`;
  return `<span style="color:var(--text-muted);font-weight:600;">${{escapeHtml(val)}}</span>`;
}}

function renderTopAndKpis() {{
  const rep = activeReport();
  const comp = rep.completeness;
  const view = rep.origins[activeOrigin] || Object.values(rep.origins)[0];

  document.getElementById("chip-hash").textContent = "sha256:" + (comp.policy_hash || "").slice(0, 12);
  const compEl = document.getElementById("chip-completeness");
  compEl.textContent = `${{comp.result}} \u00b7 dropped=${{comp.dropped_events}}`;
  compEl.className = "chip mono " + (
    comp.result === "COMPLETE" ? "pill-emerald" :
    comp.result === "MISMATCH" ? "pill-crimson" : "pill-amber"
  );

  const reachCount = view ? view.reachable_types_count : 0;
  const sinkCount = view ? view.reachable_sinks.length : 0;
  document.getElementById("kpi-reachable").textContent = String(reachCount);
  document.getElementById("kpi-reachable-sub").textContent = `${{sinkCount}} privileged sink(s) from ${{activeOrigin || "-"}}`;

  document.getElementById("kpi-syscalls").textContent = `${{comp.probes_completed}}/${{comp.probes_total}}`;
  document.getElementById("kpi-syscalls-sub").textContent = comp.mismatches > 0 ? `${{comp.mismatches}} mismatch(es)` : "0 model mismatches";

  document.getElementById("kpi-correlated").textContent = String(comp.kernel_events_correlated);
  document.getElementById("kpi-correlated-sub").textContent = `${{comp.unobservable_operations}} syscall-only unobservable`;

  const droppedEl = document.getElementById("kpi-dropped");
  droppedEl.textContent = String(comp.dropped_events);
  droppedEl.style.color = comp.dropped_events === 0 ? "#10B981" : "#F43F5E";
}}

function renderOriginPills() {{
  const rep = activeReport();
  const wrap = document.getElementById("origin-pills");
  wrap.innerHTML = "";
  const names = Object.keys(rep.origins).sort();
  if (!rep.origins[activeOrigin] && names.length) activeOrigin = names[0];

  for (const name of names) {{
    const view = rep.origins[name];
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "origin-pill" +
      (name === activeOrigin ? " active" : "") +
      (view.reachable_sinks.length > 0 ? " has-sink" : "");
    btn.textContent = name;
    btn.setAttribute("aria-pressed", name === activeOrigin ? "true" : "false");
    btn.addEventListener("click", () => {{
      activeOrigin = name;
      selectedReceiptId = null;
      renderAll();
    }});
    wrap.appendChild(btn);
  }}
}}

function renderRadar() {{
  const rep = activeReport();
  const view = rep.origins[activeOrigin];
  const svg = document.getElementById("blast-svg");
  if (!view) {{
    svg.innerHTML = "";
    return;
  }}

  // A left-to-right hop layout makes the attack path readable as a sequence.
  // The graph remains a view of the captured policy/evidence model, not a live kernel graph.
  const width = 1100, height = 620;
  const laneX = [125, 405, 685, 965];
  const top = 112, bottom = 540;
  const byHop = {{ 0: [], 1: [], 2: [], 3: [] }};
  const hopOf = (node) => Math.max(0, Math.min(3, Number(node.hop ?? node.ring ?? 0) || 0));
  for (const node of view.nodes) byHop[hopOf(node)].push(node);

  const pos = {{}};
  const originName = view.origin;
  pos[originName] = {{ x: laneX[0], y: 320 }};
  for (const hop of [1, 2, 3]) {{
    const nodes = byHop[hop];
    nodes.forEach((node, index) => {{
      const y = nodes.length === 1
        ? (top + bottom) / 2
        : top + index * ((bottom - top) / (nodes.length - 1));
      pos[node.name] = {{ x: laneX[hop], y: Math.round(y) }};
    }});
  }}

  const selected = view.receipts.find((rec) => rec.receipt_id === selectedReceiptId);
  const selectedTarget = selected ? (selected.resolved_target_type || selected.target) : null;
  const htmlParts = [];
  htmlParts.push(`
    <defs>
      <marker id="arrow-esc" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#F43F5E" />
      </marker>
      <marker id="arrow-rev" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748B" />
      </marker>
    </defs>
  `);

  const laneNames = ["COMPROMISED ORIGIN", "1 HOP AWAY", "2 HOPS AWAY", "3+ HOPS / SINKS"];
  for (let hop = 0; hop < 4; hop++) {{
    htmlParts.push(`<rect x="${{laneX[hop] - 112}}" y="54" width="224" height="520" rx="12" class="hop-lane hop-lane-${{hop}}" />`);
    htmlParts.push(`<text x="${{laneX[hop]}}" y="32" text-anchor="middle" class="hop-heading">${{laneNames[hop]}}</text>`);
    htmlParts.push(`<text x="${{laneX[hop]}}" y="47" text-anchor="middle" class="hop-count">${{byHop[hop].length}} type${{byHop[hop].length === 1 ? "" : "s"}}</text>`);
  }}

  // Draw policy relationships first so the type nodes remain legible.
  for (const rec of view.receipts) {{
    const source = pos[rec.origin];
    const targetName = rec.resolved_target_type || rec.target;
    const target = pos[targetName];
    if (!source || !target || rec.origin === targetName) continue;
    const escalation = rec.edge_kind === "ESCALATION";
    const dx = target.x - source.x;
    const dy = target.y - source.y;
    const dist = Math.hypot(dx, dy) || 1;
    const ux = dx / dist, uy = dy / dist;
    const sx = source.x + ux * 76, sy = source.y + uy * 20;
    const ex = target.x - ux * 82, ey = target.y - uy * 20;
    const bend = Math.max(26, Math.abs(dy) * 0.22) * (dy < 0 ? -1 : 1);
    const mx = (sx + ex) / 2;
    const my = (sy + ey) / 2 - bend;
    const isSelected = rec.receipt_id === selectedReceiptId;
    const cls = (escalation ? "edge-path edge-escalation" : "edge-path edge-review") + (isSelected ? " selected" : "");
    const marker = escalation ? "url(#arrow-esc)" : "url(#arrow-rev)";
    htmlParts.push(
      `<path d="M ${{sx.toFixed(1)}} ${{sy.toFixed(1)}} Q ${{mx.toFixed(1)}} ${{my.toFixed(1)}} ${{ex.toFixed(1)}} ${{ey.toFixed(1)}}" ` +
      `class="${{cls}}" marker-end="${{marker}}" data-receipt="${{escapeHtml(rec.receipt_id)}}" role="button" tabindex="0" aria-label="Inspect ${{escapeHtml(rec.edge_kind)}} edge ${{escapeHtml(rec.origin)}} to ${{escapeHtml(targetName)}}" />`
    );
  }}

  for (const node of view.nodes) {{
    const point = pos[node.name];
    if (!point) continue;
    const w = Math.min(205, Math.max(142, node.name.length * 7.3 + 30));
    const h = 48;
    const x = point.x - w / 2;
    const y = point.y - h / 2;
    const selectedNode = node.name === originName || node.name === selectedTarget || (selected && node.name === selected.origin);
    const sub = node.ring === 0 ? "COMPROMISED ORIGIN" : (node.is_sink ? "PRIVILEGED SINK" : (node.reach_mechanism || `RING ${{node.ring}}`));
    const cls = `node-group node-ring-${{node.ring}}` + (selectedNode ? " selected" : "");
    htmlParts.push(
      `<g class="${{cls}}" data-node="${{escapeHtml(node.name)}}" role="button" tabindex="0" aria-label="Inspect type ${{escapeHtml(node.name)}}, hop ${{node.hop}}" >` +
      `<title>${{escapeHtml(node.name)}} · ${{escapeHtml(sub)}}</title>` +
      `<rect x="${{x.toFixed(1)}}" y="${{y.toFixed(1)}}" width="${{w.toFixed(1)}}" height="${{h}}" rx="9" class="node-pill" />` +
      `<text x="${{point.x}}" y="${{point.y - 4}}" text-anchor="middle" class="node-label">${{escapeHtml(node.name)}}</text>` +
      `<text x="${{point.x}}" y="${{point.y + 14}}" text-anchor="middle" class="node-sub">${{escapeHtml(sub)}}</text>` +
      `</g>`
    );
  }}

  svg.setAttribute("viewBox", `0 0 ${{width}} ${{height}}`);
  svg.setAttribute("aria-label", `Hop-by-hop blast radius for compromised process type ${{originName}}`);
  svg.innerHTML = htmlParts.join("");

  svg.addEventListener("keydown", (event) => {{
    if ((event.key === "Enter" || event.key === " ") && event.target.matches(".edge-path,.node-group")) {{
      event.preventDefault();
      event.target.dispatchEvent(new MouseEvent("click", {{ bubbles: true }}));
    }}
  }});

  svg.querySelectorAll(".edge-path").forEach((element) => {{
    element.addEventListener("click", () => {{
      const receiptId = element.getAttribute("data-receipt");
      const receipt = view.receipts.find((item) => item.receipt_id === receiptId);
      if (receipt) {{
        selectedReceiptId = receipt.receipt_id;
        showReceipt(receipt);
        renderRadar();
      }}
    }});
  }});

  svg.querySelectorAll(".node-group").forEach((element) => {{
    element.addEventListener("click", () => {{
      const name = element.getAttribute("data-node");
      const match = view.receipts.find((receipt) => (receipt.resolved_target_type || receipt.target) === name) ||
                    view.receipts.find((receipt) => receipt.origin === name);
      if (match) {{
        selectedReceiptId = match.receipt_id;
        showReceipt(match);
        renderRadar();
      }} else {{
        const node = view.nodes.find((item) => item.name === name);
        if (node) showNodeSummary(node);
      }}
    }});
  }});
}}

function showNodeSummary(nodeObj) {{
  document.getElementById("drawer-id").textContent = "NODE \u00b7 RING " + nodeObj.ring;
  document.getElementById("rec-origin").textContent = nodeObj.name;
  document.getElementById("rec-op").textContent = nodeObj.reach_mechanism;
  document.getElementById("rec-target").textContent = nodeObj.attaches.join(", ") || "(no attach paths)";
  document.getElementById("rec-hop").textContent = `Hop ${{nodeObj.hop}} / Ring ${{nodeObj.ring}}`;
  document.getElementById("rec-static").textContent = nodeObj.abilities.join(", ") || "(none)";
  document.getElementById("rec-syscall").textContent = "-";
  document.getElementById("rec-witness").textContent = "-";
  document.getElementById("rec-state").innerHTML = statePillHtml(nodeObj.evidence_state);
  document.getElementById("rec-log-lines").textContent =
    nodeObj.sink_reasons.length
      ? "Privileged sink capabilities: " + nodeObj.sink_reasons.join(", ")
      : "No direct syscall probe attached to origin node itself; click an outgoing edge or matrix row.";
}}

function showReceipt(rec) {{
  document.getElementById("drawer-id").textContent = rec.receipt_id;
  document.getElementById("rec-origin").textContent = rec.origin;
  document.getElementById("rec-op").textContent = `${{rec.op}} (${{rec.edge_kind}})`;
  document.getElementById("rec-target").textContent =
    rec.resolved_target_type && rec.resolved_target_type !== rec.target
      ? `${{rec.target}} \u2192 ${{rec.resolved_target_type}}`
      : rec.target;
  document.getElementById("rec-hop").textContent = `Hop ${{rec.hop}} / Ring ${{rec.ring}}`;
  document.getElementById("rec-static").innerHTML = outcomeBadge(rec.static_prediction);
  document.getElementById("rec-syscall").innerHTML = rec.syscall_outcome
    ? `${{outcomeBadge(rec.syscall_classification || rec.syscall_outcome)}} <span style="color:#94A3B8;">(raw=${{rec.syscall_outcome}}, errno=${{rec.syscall_errno}}, L${{rec.syscall_line}})</span>`
    : '<span style="color:#64748B;">not probed</span>';
  document.getElementById("rec-witness").innerHTML = rec.kernel_witness_verdict
    ? `${{outcomeBadge(rec.kernel_witness_verdict)}} <span style="color:#94A3B8;">(L${{rec.kernel_witness_line}})</span>`
    : '<span style="color:#64748B;">unobservable / absent</span>';
  document.getElementById("rec-state").innerHTML = statePillHtml(rec.evidence_state);

  const lines = [];
  if (rec.syscall_raw) {{
    lines.push(`<span class="term-ln">L${{rec.syscall_line}}</span>${{escapeHtml(rec.syscall_raw)}}`);
  }}
  if (rec.kernel_witness_raw) {{
    lines.push(`<span class="term-ln">L${{rec.kernel_witness_line}}</span>${{escapeHtml(rec.kernel_witness_raw)}}`);
  }}
  document.getElementById("rec-log-lines").innerHTML = lines.length
    ? lines.join("<br />")
    : '<span style="color:#64748B;">Static-only prediction — run on-target kprobe + libsecpolev verification boot to attach serial log lines.</span>';
}}

function renderMatrix() {{
  const rep = activeReport();
  const rows = rep.receipts.filter((r) => {{
    if (activeFilter === "escalation") return r.edge_kind === "ESCALATION";
    if (activeFilter === "correlated") return r.evidence_state === "OBSERVED_AND_CORRELATED";
    if (activeFilter === "denied") return (r.syscall_outcome === "DENY" && !["INCONCLUSIVE", "SETUP_FAILURE"].includes(r.syscall_classification)) || r.static_prediction === "DENY";
    return true;
  }});

  document.getElementById("matrix-count").textContent = `${{rows.length}} row${{rows.length === 1 ? "" : "s"}}`;
  const tbody = document.getElementById("matrix-tbody");
  tbody.innerHTML = rows.map((r) => `
    <tr data-rid="${{escapeHtml(r.receipt_id)}}">
      <td class="mono" style="color:#94A3B8;">${{escapeHtml(r.receipt_id)}}</td>
      <td class="mono">${{escapeHtml(r.origin)}}</td>
      <td class="mono">${{escapeHtml(r.op)}}</td>
      <td class="mono">${{escapeHtml(r.target)}}</td>
      <td class="mono">${{r.hop}}</td>
      <td class="mono">${{outcomeBadge(r.static_prediction)}}</td>
      <td class="mono">${{r.syscall_outcome ? outcomeBadge(r.syscall_classification || r.syscall_outcome) + " (e=" + r.syscall_errno + ")" : '<span style="color:#64748B;">-</span>'}}</td>
      <td class="mono">${{r.kernel_witness_verdict ? outcomeBadge(r.kernel_witness_verdict) + " (L" + r.kernel_witness_line + ")" : '<span style="color:#64748B;">-</span>'}}</td>
      <td>${{statePillHtml(r.evidence_state)}}</td>
    </tr>
  `).join("");

  tbody.querySelectorAll("tr").forEach((tr) => {{
    tr.addEventListener("click", () => {{
      const rid = tr.getAttribute("data-rid");
      const rec = rep.receipts.find((x) => x.receipt_id === rid);
      if (rec) {{
        selectedReceiptId = rec.receipt_id;
        if (rep.origins[rec.origin]) activeOrigin = rec.origin;
        renderOriginPills();
        renderTopAndKpis();
        renderRadar();
        showReceipt(rec);
      }}
    }});
  }});
}}

function renderAll() {{
  renderScenarioPills();
  renderOriginPills();
  diffToggle.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.mode === activeMode));
  renderTopAndKpis();
  renderRadar();
  renderMatrix();

  const rep = activeReport();
  const view = rep.origins[activeOrigin];
  if (view && !selectedReceiptId) {{
    const first = view.receipts.find((r) => r.edge_kind === "ESCALATION") || view.receipts[0];
    if (first) {{
      selectedReceiptId = first.receipt_id;
      showReceipt(first);
    }} else if (view.nodes[0]) {{
      showNodeSummary(view.nodes[0]);
    }}
  }}
}}

// Initialize Before/After toggle if diff data present
const diffToggle = document.getElementById("diff-toggle");
if (BLAST_DATA.after || (BLAST_DATA.scenarios || []).some((item) => item.after)) {{
  diffToggle.style.display = "inline-flex";
  diffToggle.querySelectorAll(".seg-btn").forEach((btn) => {{
    btn.addEventListener("click", () => {{
      activeMode = btn.getAttribute("data-mode");
      if (activeMode === "after" && activeScenarioPair() && !activeScenarioPair().after) return;
      diffToggle.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
      selectedReceiptId = null;
      renderAll();
    }});
  }});
}}

document.getElementById("matrix-filters").querySelectorAll(".filter-pill").forEach((btn) => {{
  btn.addEventListener("click", () => {{
    activeFilter = btn.getAttribute("data-filter");
    document.querySelectorAll(".filter-pill").forEach((b) => b.classList.toggle("active", b === btn));
    renderMatrix();
  }});
}});

renderAll();
</script>
</body>
</html>
"""
