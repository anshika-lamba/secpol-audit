from __future__ import annotations

import json
from pathlib import Path

from harness.generate_dashboard import _relativize_paths, build_dashboard_payload


ROOT = Path(__file__).resolve().parents[1]


def test_dashboard_scenarios_retain_runtime_evidence_boundaries() -> None:
    payload = build_dashboard_payload(ROOT)
    scenarios = {item["id"]: item for item in payload["scenarios"]}

    assert set(scenarios) == {
        "M3_blast_escalate",
        "M0_blast_clean",
        "ADAS_12svc_blast",
        "ADAS_12svc_fixed_blast",
    }
    expected = {
        "M3_blast_escalate": 12,
        "M0_blast_clean": 12,
        "ADAS_12svc_blast": 16,
        "ADAS_12svc_fixed_blast": 16,
    }
    for scenario_id, count in expected.items():
        completeness = scenarios[scenario_id]["completeness"]
        assert completeness["result"] == "COMPLETE"
        assert completeness["probes_total"] == count
        assert completeness["probes_completed"] == count
        assert completeness["kernel_events_correlated"] == count
        assert completeness["dropped_events"] == 0
        assert completeness["mismatches"] == 0

    m3 = scenarios["M3_blast_escalate"]["origins"]["ivi_ui_t"]
    m0 = scenarios["M0_blast_clean"]["origins"]["ivi_ui_t"]
    assert m3["escalation_chains"] == [
        "ivi_ui_t -> diag_helper_t",
        "ivi_ui_t -> diag_helper_t -> can_hal_t",
    ]
    assert m0["escalation_chains"] == []
    assert any(r["evidence_state"] == "OBSERVED_AND_CORRELATED" for r in m3["receipts"])
    assert any(r["evidence_state"] == "STATIC_ONLY" for r in m3["receipts"])


def test_dashboard_embeds_the_shared_policy_analysis_contract() -> None:
    from secpol_audit.service import SecpolPlatformService

    payload = build_dashboard_payload(ROOT)
    scenarios = {item["id"]: item for item in payload["scenarios"]}
    service = SecpolPlatformService(ROOT)
    for scenario_id, scenario in scenarios.items():
        analysis = scenario["policy_analysis"]
        expected = service.analyze_policy(
            ROOT / scenario["policy_path"],
            ifs_path=ROOT / scenario["ifs_path"],
        )
        # Dashboard payloads intentionally strip machine-specific workspace
        # prefixes. Normalize the independently generated service result in
        # exactly the same way before comparing the shared contract.
        assert analysis == _relativize_paths(expected, ROOT)

    m3 = scenarios["M3_blast_escalate"]["policy_analysis"]
    m0 = scenarios["M0_blast_clean"]["policy_analysis"]
    assert any(path["chain"] == "ivi_ui_t -> diag_helper_t -> can_hal_t"
               for path in m3["escalation_chains"])
    assert m0["escalation_chains"] == []


def test_dashboard_snapshot_does_not_leak_workspace_absolute_paths() -> None:
    payload = build_dashboard_payload(ROOT)
    serialized = json.dumps(payload)
    assert str(ROOT.resolve()) not in serialized
    assert "/mnt/data/" not in serialized
    assert payload["witness"]["review"]["state"] == "NOT_REVIEWED"
    assert payload["target"]["cpu_percent"] is None
    assert payload["target"]["memory_free_kb"] is None


def test_dashboard_template_is_offline_first_and_has_all_product_views() -> None:
    template = (ROOT / "web-dashboard" / "template.html").read_text(encoding="utf-8")
    assert "__DASHBOARD_JSON__" in template
    assert "https://cdn." not in template
    assert "fonts.googleapis.com" not in template
    for page in ("overview", "blast", "remediation", "build", "ipc", "target", "witness"):
        assert f'id="page-{page}"' in template
    assert "OBSERVED_AND_CORRELATED" in template
    assert "NOT_REVIEWED" not in template  # Supplied by the generated evidence snapshot.
    assert 'id="product-home-link"' in template
    assert "color-scheme: dark" in template
    assert "--canvas:#080b0e" in template
    assert "Review queue · deterministic findings" in template
    assert 'id="policy-review-context"' in template
    assert "scenario-level runtime counts are context" in template
    assert "Inspect reachable paths" in template
    assert "Compare capture receipts" in template
    assert "data-review-action" in template


def test_public_product_landing_is_separate_from_generated_workbench() -> None:
    landing = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    generator = (ROOT / "harness" / "generate_dashboard.py").read_text(encoding="utf-8")
    assert "See the path." in landing
    assert "Verify the block." in landing
    assert 'href="./workbench.html"' in landing
    assert "KPROBE_JSON" in landing and "SECPOLEV_JSON" in landing
    assert "NOT_REVIEWED" in landing
    assert "physical-hardware validation" in landing
    assert "topology-canvas" in landing
    assert "prefers-reduced-motion:reduce" in landing
    assert "requestAnimationFrame" in landing
    assert "IntersectionObserver" in landing
    assert "getContext('webgl'" in landing
    assert "gl_Position=vec4(projected" in landing
    assert "u_scroll" in landing and "pointer parallax" not in landing
    assert "draw2DFallback" in landing
    assert "gl_PointSize=clamp" in landing
    assert "u_resolution.x/max(1.0,u_resolution.y)" in landing
    assert "routeBuffer" in landing and "scenario==='m3'?4:2" in landing
    assert "window.updateTopologyScene" in landing
    assert ".topology-canvas{display:block;opacity:.72}" in landing
    assert "@media(prefers-reduced-motion:reduce){.topology-canvas{display:none}" not in landing
    workbench = (ROOT / "web-dashboard" / "template.html").read_text(encoding="utf-8")
    assert "@keyframes routePulse" in workbench
    assert "prefers-reduced-motion: reduce" in workbench
    assert 'docs" / "workbench.html' in generator
    assert 'docs" / "index.html' not in generator
    assert "https://fonts.googleapis.com" not in landing
    assert "https://cdn." not in landing
