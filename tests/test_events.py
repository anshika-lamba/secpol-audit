"""Tests for QNX 8.0 `libsecpolev` kernel-trace correlation (`secpol-audit verify-events`)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from secpol_audit.cli import main
from secpol_audit.events import correlate_events, parse_events_file, parse_events_text
from secpol_audit.ir import ParseDiagnostic, Severity
from secpol_audit.parser_ifs import parse_ifs_file
from secpol_audit.parser_secpol import parse_secpol_file

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "tests/fixtures/sample_qemu_logs"
M0_SENTRY_POLICY = REPO_ROOT / "qnx_demo/mutants/M0_sentry_clean.secpol"
M3_SENTRY_POLICY = REPO_ROOT / "qnx_demo/mutants/M3_sentry_escalate.secpol"
SENTRY_IFS = REPO_ROOT / "qnx_demo/build_sentry.ifs.in"


def _assert_real_sentry_read_authorization_events(parsed) -> None:
    """Assert principal and object identity for real Resource Manager authorization events."""
    sentry_reads = [
        event
        for event in parsed.events
        if event.kind == "custom"
        and (
            event.class_name == "sentry"
            or event.perm == "read_events"
            or event.obj_type == "secpol_sentry_t"
        )
    ]

    grants = [event for event in sentry_reads if event.verdict == "OK"]
    denials = [event for event in sentry_reads if event.verdict == "DENIED"]

    assert len(sentry_reads) == 7
    assert len(grants) == 6
    assert len(denials) == 1

    for event in grants:
        assert event.type == "audit_reader_t"
        assert event.class_name == "sentry"
        assert event.perm == "read_events"
        assert event.obj_type == "secpol_sentry_t"

    for event in denials:
        assert event.type == "ivi_ui_t"
        assert event.class_name == "sentry"
        assert event.perm == "read_events"
        assert event.obj_type == "secpol_sentry_t"


def test_sentry_policies_parse_and_check_cleanly() -> None:
    rc_m0 = main(["check", str(M0_SENTRY_POLICY), "--ifs", str(SENTRY_IFS), "--no-secpolcompile"])
    assert rc_m0 == 0

    p0 = parse_secpol_file(M0_SENTRY_POLICY)
    assert "sentry" in p0.classes
    assert p0.classes["sentry"].permissions == ("read_events",)
    sentry_abilities = [
        spec.name
        for r in p0.ability_rules
        if "secpol_sentry_t" in r.sources
        for spec in r.abilities
    ]
    assert "trace" in sentry_abilities

    rc_m3 = main(["check", str(M3_SENTRY_POLICY), "--ifs", str(SENTRY_IFS), "--no-secpolcompile"])
    assert rc_m3 == 1


def test_parse_events_jsonl_alerts_stats_and_fixture_detection() -> None:
    parsed = parse_events_file(FIXTURES / "sentry_M3_2hop_fixture.log")
    assert parsed.is_synthetic_fixture is True
    assert len(parsed.events) == 9
    assert len(parsed.alerts) == 2
    assert parsed.stats is not None
    assert (parsed.stats.ok, parsed.stats.denied, parsed.stats.dropped) == (7, 2, 0)
    assert parsed.sentry_read_auth == "OK"
    assert parsed.sentry_read_unauth == "DENIED"

    # Real (untagged) log must report is_synthetic_fixture=False
    raw = (
        'SECPOLEV_JSON:{"ts_ns":100,"verdict":"OK","proc":"p","type":"t","kind":"ability",'
        '"ability":"trace","root":false,"range":null,"path":"","status":"","class":"","perm":"","obj_type":""}\n'
        "SECPOLEV_STATS: ok=1 denied=0 dropped=0\n"
    )
    real_parsed = parse_events_text(raw, "real.log")
    assert real_parsed.is_synthetic_fixture is False
    assert len(real_parsed.events) == 1


@pytest.mark.parametrize(
    "bad_log",
    [
        'SECPOLEV_JSON:{not valid json}\n',
        'SECPOLEV_JSON:{"ts_ns":1,"verdict":"MAYBE","proc":"p","type":"t","kind":"ability"}\n',
        'SECPOLEV_JSON:{"ts_ns":1,"verdict":"OK","proc":"p","type":"t","kind":"bogus"}\n',
        'SECPOLEV_JSON:{"ts_ns":-5,"verdict":"OK","proc":"p","type":"t","kind":"ability"}\n',
        'SECPOLEV_ALERT:{"kind":"multi_hop_chain","chain":"not_a_list","ts_ns":1}\n',
        "SECPOLEV_STATS: ok=abc denied=0 dropped=0\n",
        "Just boot noise without any secpolev lines\n",
    ],
)
def test_parse_events_fail_closed_on_malformed_lines(bad_log: str) -> None:
    with pytest.raises(ParseDiagnostic) as exc:
        parse_events_text(bad_log, "bad.log")
    assert exc.value.code == "PARSE_ERROR"


def test_correlate_m3_sentry_detects_verified_2hop_chain_and_custom_perm() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    ifs = parse_ifs_file(SENTRY_IFS)
    log = parse_events_file(FIXTURES / "sentry_M3_2hop_fixture.log")

    res = correlate_events(log, policy, ifs=ifs)
    # This historical synthetic fixture contains alert telemetry but no PID-linked
    # LINEAGE_HOP witnesses. It must not be accepted as causal proof.
    assert res.verified_edges == []
    assert res.verified_chains == [["ivi_ui_t", "diag_helper_t"]]
    assert ["ivi_ui_t", "diag_helper_t", "can_hal_t"] not in res.verified_chains
    assert any(f.rule_id == "KERNEL_TRACE_LINEAGE_INCOMPLETE" for f in res.findings)
    assert any(f.rule_id == "KERNEL_TRACE_ESCALATION_OBSERVED" for f in res.findings)
    assert len(res.custom_perm_grants) == 1
    assert res.custom_perm_grants[0].type == "audit_reader_t"
    assert len(res.custom_perm_denials) == 1
    assert res.custom_perm_denials[0].type == "ivi_ui_t"
    assert len(res.unexpected_denials) == 0
    # Blocked direct attempts include both ivi_ui_t channel_connect DENIED and custom sentry:read_events DENIED
    assert len(res.blocked_direct_attempts) == 2

    crit_rules = [f for f in res.findings if f.rule_id == "KERNEL_TRACE_ESCALATION_OBSERVED"]
    assert crit_rules == []


def test_correlate_m0_sentry_clean_passes_with_zero_findings() -> None:
    policy = parse_secpol_file(M0_SENTRY_POLICY)
    ifs = parse_ifs_file(SENTRY_IFS)
    log = parse_events_file(FIXTURES / "sentry_M0_clean_fixture.log")

    res = correlate_events(log, policy, ifs=ifs)
    assert res.verified_edges == []
    assert res.verified_chains == []
    assert res.findings == []
    assert len(res.blocked_direct_attempts) == 3
    assert len(res.custom_perm_grants) == 1
    assert len(res.custom_perm_denials) == 1


def test_correlate_dropped_events_and_unexpected_denials() -> None:
    policy = parse_secpol_file(M0_SENTRY_POLICY)
    log_text = (
        "# SYNTHETIC UNIT-TEST FIXTURE\n"
        'SECPOLEV_JSON:{"ts_ns":100,"verdict":"DENIED","proc":"secpol_sentry","type":"secpol_sentry_t",'
        '"kind":"ability","ability":"trace","root":false,"range":null,"path":"","status":"","class":"","perm":"","obj_type":""}\n'
        'SECPOLEV_JSON:{"ts_ns":200,"verdict":"DENIED","proc":"cat","type":"audit_reader_t",'
        '"kind":"custom","ability":"","root":false,"range":null,"path":"","status":"","class":"sentry","perm":"read_events","obj_type":"secpol_sentry_t"}\n'
        "SECPOLEV_STATS: ok=10 denied=2 dropped=3\n"
    )
    log = parse_events_text(log_text, "dropped_and_denied.log")
    res = correlate_events(log, policy)

    rule_ids = {f.rule_id for f in res.findings}
    assert "SECPOLEV_DROPPED_EVENTS" in rule_ids
    assert "UNEXPECTED_RUNTIME_DENIAL" in rule_ids
    assert len(res.unexpected_denials) == 2


def test_cli_verify_events_exit_codes_sarif_html_and_svg(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # 1. Clean sentry fixture -> exit 0
    rc_clean = main(
        [
            "verify-events",
            str(M0_SENTRY_POLICY),
            "--log",
            str(FIXTURES / "sentry_M0_clean_fixture.log"),
            "--ifs",
            str(SENTRY_IFS),
        ]
    )
    out_clean = capsys.readouterr().out
    assert rc_clean == 0
    assert "PASS (0 findings)" in out_clean

    # 2. Vulnerable M3 sentry fixture -> exit 1 + SARIF 2.1.0 + offline HTML & SVG with KERNEL TRACE VERIFIED badge
    sarif_out = tmp_path / "verify_events.sarif.json"
    html_out = tmp_path / "verify_events.html"
    svg_out = tmp_path / "verify_events.svg"

    rc_vuln = main(
        [
            "verify-events",
            str(M3_SENTRY_POLICY),
            "--log",
            str(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log"),
            "--ifs",
            str(SENTRY_IFS),
            "--format",
            "sarif",
            "--output",
            str(sarif_out),
            "--html",
            str(html_out),
            "--svg",
            str(svg_out),
        ]
    )
    assert rc_vuln == 1

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    sarif_rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "KERNEL_TRACE_ESCALATION_OBSERVED" in sarif_rule_ids

    html_doc = html_out.read_text(encoding="utf-8")
    assert "KERNEL TRACE VERIFIED" in html_doc
    assert "http://" not in html_doc
    assert "https://" not in html_doc

    svg_doc = svg_out.read_text(encoding="utf-8")
    assert "KERNEL TRACE VERIFIED" in svg_doc
    root = ET.fromstring(svg_doc)
    assert root.tag.endswith("svg")

    # 3. Malformed event log -> exit 2 (fail-closed)
    bad_log = tmp_path / "broken.log"
    bad_log.write_text("SECPOLEV_JSON:{broken\n", encoding="utf-8")
    rc_bad = main(["verify-events", str(M0_SENTRY_POLICY), "--log", str(bad_log)])
    err_bad = capsys.readouterr().err
    assert rc_bad == 2
    assert "PARSE_ERROR" in err_bad


def test_real_qnx8_m0_sentry_clean_log_passes_with_zero_findings(capsys) -> None:
    real_m0_log = REPO_ROOT / "evidence/qemu_logs/M0_sentry_clean.log"
    assert real_m0_log.is_file(), "Real QNX 8.0 M0_sentry_clean.log must exist in evidence/qemu_logs/"

    pol = parse_secpol_file(M0_SENTRY_POLICY)
    ifs = parse_ifs_file(SENTRY_IFS)
    parsed = parse_events_file(real_m0_log)
    _assert_real_sentry_read_authorization_events(parsed)
    res = correlate_events(parsed, pol, ifs=ifs)

    assert len(parsed.events) == 281
    assert parsed.alerts == []
    assert parsed.stats.dropped == 0
    assert res.findings == []
    assert res.verified_edges == []
    assert len(res.custom_perm_grants) == 6
    assert len(res.custom_perm_denials) == 1

    rc = main(
        [
            "verify-events",
            str(M0_SENTRY_POLICY),
            "--log",
            str(real_m0_log),
            "--ifs",
            str(SENTRY_IFS),
            "--format",
            "json",
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["summary"]["total_findings"] == 0
    assert out["summary"]["stats"]["dropped"] == 0
    assert out["summary"]["verified_escalation_edges"] == 0


def test_real_qnx8_m3_sentry_escalate_log_confirms_2hop_chain(capsys, tmp_path: Path) -> None:
    real_m3_log = REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log"
    assert real_m3_log.is_file(), "Real QNX 8.0 M3_sentry_escalate.log must exist in evidence/qemu_logs/"

    pol = parse_secpol_file(M3_SENTRY_POLICY)
    ifs = parse_ifs_file(SENTRY_IFS)
    parsed = parse_events_file(real_m3_log)
    _assert_real_sentry_read_authorization_events(parsed)
    res = correlate_events(parsed, pol, ifs=ifs)

    assert len(parsed.events) == 329
    assert len(parsed.alerts) == 0
    assert len(parsed.lineage_hops) == 2
    assert parsed.stats.dropped == 0
    assert all(src != "-" and dst != "-" for src, dst in res.verified_edges)
    assert res.verified_edges == [
        ("diag_helper_t", "can_hal_t"),
        ("ivi_ui_t", "diag_helper_t"),
    ]
    assert {tuple(chain) for chain in res.verified_chains} == {
        ("ivi_ui_t", "diag_helper_t"),
        ("ivi_ui_t", "diag_helper_t", "can_hal_t"),
    }
    assert len(res.custom_perm_grants) == 6
    assert len(res.custom_perm_denials) == 1

    rule_ids = [f.rule_id for f in res.findings]
    assert rule_ids == ["KERNEL_TRACE_ESCALATION_OBSERVED"]
    assert res.findings[0].severity == Severity.CRITICAL
    assert "ivi_ui_t -> diag_helper_t -> can_hal_t" in res.findings[0].message

    sarif_out = tmp_path / "m3_real.sarif"
    rc = main([
        "verify-events", str(M3_SENTRY_POLICY), "--log", str(real_m3_log),
        "--ifs", str(SENTRY_IFS), "--format", "sarif", "--output", str(sarif_out),
    ])
    assert rc == 1
    sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert [r["ruleId"] for r in sarif_doc["runs"][0]["results"]] == [
        "KERNEL_TRACE_ESCALATION_OBSERVED"
    ]


def test_parse_events_tracks_multi_client_auth_reads() -> None:
    text = (
        "# SYNTHETIC UNIT-TEST FIXTURE\n"
        "SENTRY_CLIENT1_AUTH=OK bytes=412\n"
        "SENTRY_CLIENT2_AUTH=OK bytes=412\n"
        "SENTRY_READ_UNAUTH=DENIED errno=13\n"
        "SECPOLEV_STATS: ok=42 denied=1 dropped=0\n"
    )
    parsed = parse_events_text(text, "multi_client.log")
    assert parsed.sentry_client_reads == {
        "SENTRY_CLIENT1_AUTH": "OK",
        "SENTRY_CLIENT2_AUTH": "OK",
    }
    assert parsed.sentry_read_auth == "OK"
    assert parsed.sentry_read_unauth == "DENIED"




def test_legacy_verifier_rejects_ambiguous_parent_witness() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    parent = next(
        ev for ev in parsed.events
        if ev.pid == parsed.lineage_hops[0].parent_pid
        and ev.type == parsed.lineage_hops[0].origin_type
        and ev.ability == "settypeid"
        and ev.verdict == "OK"
    )
    ambiguous = replace(parsed, events=[*parsed.events, replace(parent, line=parent.line + 1000)])
    res = correlate_events(ambiguous, policy, ifs=parse_ifs_file(SENTRY_IFS))
    assert res.verified_chains == []
    assert not any(f.rule_id == "KERNEL_TRACE_ESCALATION_OBSERVED" for f in res.findings)
    assert any(f.rule_id == "KERNEL_TRACE_LINEAGE_INCOMPLETE" for f in res.findings)


def test_legacy_verifier_marks_missing_second_hop_incomplete() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    partial = replace(parsed, lineage_hops=parsed.lineage_hops[:1])
    res = correlate_events(partial, policy, ifs=parse_ifs_file(SENTRY_IFS))
    assert res.verified_chains == [["ivi_ui_t", "diag_helper_t"]]
    assert ["ivi_ui_t", "diag_helper_t", "can_hal_t"] not in res.verified_chains
    assert any(f.rule_id == "KERNEL_TRACE_LINEAGE_INCOMPLETE" for f in res.findings)
    assert any(f.rule_id == "KERNEL_TRACE_ESCALATION_OBSERVED" for f in res.findings)


def test_legacy_verifier_does_not_treat_alert_as_causal_lineage() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    alert_only = replace(parsed, lineage_hops=[])
    res = correlate_events(alert_only, policy, ifs=parse_ifs_file(SENTRY_IFS))
    assert res.verified_edges == []
    assert res.verified_chains == []
    assert not any(f.rule_id == "KERNEL_TRACE_ESCALATION_OBSERVED" for f in res.findings)


def test_legacy_verifier_rejects_duplicate_lineage_hop_records() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    duplicated = replace(parsed, lineage_hops=[*parsed.lineage_hops, parsed.lineage_hops[0]])
    res = correlate_events(duplicated, policy, ifs=parse_ifs_file(SENTRY_IFS))
    assert res.verified_edges == []
    assert res.verified_chains == []
    assert any(f.rule_id == "KERNEL_TRACE_LINEAGE_INCOMPLETE" for f in res.findings)


def test_legacy_verifier_rejects_out_of_order_hop_records() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    reordered = replace(parsed, lineage_hops=list(reversed(parsed.lineage_hops)))
    res = correlate_events(reordered, policy, ifs=parse_ifs_file(SENTRY_IFS))
    assert res.verified_edges == []
    assert res.verified_chains == []
    assert any(f.rule_id == "KERNEL_TRACE_LINEAGE_INCOMPLETE" for f in res.findings)


def test_legacy_verifier_rejects_contradictory_parent_verdicts() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    parent = next(
        ev for ev in parsed.events
        if ev.pid == parsed.lineage_hops[0].parent_pid
        and ev.type == parsed.lineage_hops[0].origin_type
        and ev.kind == "ability" and ev.ability == "settypeid"
    )
    contradictory = replace(parsed, events=[
        *parsed.events, replace(parent, verdict="DENIED", ts_ns=parent.ts_ns + 1)
    ])
    res = correlate_events(contradictory, policy, ifs=parse_ifs_file(SENTRY_IFS))
    assert res.verified_chains == []
    assert not any(f.rule_id == "KERNEL_TRACE_ESCALATION_OBSERVED" for f in res.findings)
    assert any(f.rule_id == "KERNEL_TRACE_CONTRADICTED" for f in res.findings)
    assert res.verification_state == "CONTRADICTED"
    assert res.to_dict()["summary"]["verification_state"] == "CONTRADICTED"


def test_legacy_verifier_rejects_invalid_settypeid_range() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    parent = next(
        ev for ev in parsed.events
        if ev.pid == parsed.lineage_hops[0].parent_pid
        and ev.type == parsed.lineage_hops[0].origin_type
        and ev.kind == "ability" and ev.ability == "settypeid"
        and ev.verdict == "OK"
    )
    malformed = replace(parsed, events=[
        replace(ev, range=(9, 2)) if ev is parent else ev for ev in parsed.events
    ])
    res = correlate_events(malformed, policy, ifs=parse_ifs_file(SENTRY_IFS))
    assert res.verified_chains == []
    assert not any(f.rule_id == "KERNEL_TRACE_ESCALATION_OBSERVED" for f in res.findings)
    assert any(f.rule_id == "KERNEL_TRACE_LINEAGE_INCOMPLETE" for f in res.findings)


def test_legacy_verifier_requires_each_hop_to_follow_previous_child_witness() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    second = parsed.lineage_hops[1]
    second_parent = next(
        ev for ev in parsed.events
        if ev.pid == second.parent_pid and ev.type == second.origin_type
        and ev.kind == "ability" and ev.ability == "settypeid" and ev.verdict == "OK"
    )
    first_child = next(
        ev for ev in parsed.events
        if ev.pid == parsed.lineage_hops[0].child_pid
        and ev.type == parsed.lineage_hops[0].requested_target_type
        and ev.kind == "ability"
    )
    reordered_events = [
        replace(ev, ts_ns=first_child.ts_ns - 1)
        if ev is second_parent else ev
        for ev in parsed.events
    ]
    res = correlate_events(
        replace(parsed, events=reordered_events), policy, ifs=parse_ifs_file(SENTRY_IFS)
    )
    assert res.verified_chains == [["ivi_ui_t", "diag_helper_t"]]
    assert ["ivi_ui_t", "diag_helper_t", "can_hal_t"] not in res.verified_chains
    assert any(f.rule_id == "KERNEL_TRACE_ESCALATION_OBSERVED" for f in res.findings)
    assert any(f.rule_id == "KERNEL_TRACE_LINEAGE_INCOMPLETE" for f in res.findings)


def test_legacy_verifier_reports_lineage_outcome_mismatch_as_contradicted() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    first = parsed.lineage_hops[0]
    mismatched = replace(
        parsed,
        lineage_hops=[
            replace(hop, outcome="DENIED", errno=13) if hop.hop == first.hop else hop
            for hop in parsed.lineage_hops
        ],
    )
    res = correlate_events(mismatched, policy, ifs=parse_ifs_file(SENTRY_IFS))
    assert res.verification_state == "CONTRADICTED"
    contradiction = [f for f in res.findings if f.rule_id == "KERNEL_TRACE_CONTRADICTED"]
    assert len(contradiction) == 1
    assert contradiction[0].severity == Severity.ERROR
    assert "LINEAGE_HOP reports DENIED" in contradiction[0].message
    assert not any(f.rule_id == "KERNEL_TRACE_ESCALATION_OBSERVED" for f in res.findings)


def test_legacy_verifier_distinguishes_same_verdict_ambiguity_from_contradiction() -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    parent = next(
        ev for ev in parsed.events
        if ev.pid == parsed.lineage_hops[0].parent_pid
        and ev.type == parsed.lineage_hops[0].origin_type
        and ev.kind == "ability" and ev.ability == "settypeid"
        and ev.verdict == "OK"
    )
    ambiguous = replace(parsed, events=[*parsed.events, replace(parent, line=parent.line + 1000)])
    res = correlate_events(ambiguous, policy, ifs=parse_ifs_file(SENTRY_IFS))
    assert res.verification_state == "INCOMPLETE"
    assert any(f.rule_id == "KERNEL_TRACE_LINEAGE_INCOMPLETE" for f in res.findings)
    assert not any(f.rule_id == "KERNEL_TRACE_CONTRADICTED" for f in res.findings)


def test_cli_verify_events_prints_contradicted_state(tmp_path: Path, capsys) -> None:
    policy = parse_secpol_file(M3_SENTRY_POLICY)
    parsed = parse_events_file(REPO_ROOT / "evidence/qemu_logs/M3_sentry_escalate.log")
    first = parsed.lineage_hops[0]
    changed = replace(
        parsed,
        lineage_hops=[
            replace(hop, outcome="DENIED", errno=13) if hop.hop == first.hop else hop
            for hop in parsed.lineage_hops
        ],
    )
    # Serialize a minimal faithful event log with one contradictory hop and the
    # original event witnesses; parser output is then exercised through the CLI.
    records = []
    for ev in changed.events:
        records.append("SECPOLEV_JSON:" + json.dumps({
            "ts_ns": ev.ts_ns, "pid": ev.pid, "verdict": ev.verdict,
            "proc": ev.proc, "type": ev.type, "kind": ev.kind,
            "ability": ev.ability, "root": ev.root,
            "range": list(ev.range) if ev.range is not None else None,
            "path": ev.path, "status": ev.status, "class": ev.class_name,
            "perm": ev.perm, "obj_type": ev.obj_type,
        }))
    for hop in changed.lineage_hops:
        records.append(
            f"LINEAGE_HOP{hop.hop}:" + json.dumps({
                "parent_pid": hop.parent_pid, "child_pid": hop.child_pid,
                "origin_type": hop.origin_type,
                "requested_target_type": hop.requested_target_type,
                "outcome": hop.outcome, "errno": hop.errno,
            })
        )
    records.append("SECPOLEV_STATS: ok=1 denied=1 dropped=0")
    log_path = tmp_path / "contradicted.log"
    log_path.write_text("\n".join(records) + "\n", encoding="utf-8")
    rc = main([
        "verify-events", str(M3_SENTRY_POLICY), "--log", str(log_path),
        "--ifs", str(SENTRY_IFS),
    ])
    output = capsys.readouterr().out
    assert rc == 1
    assert "Verification state: CONTRADICTED" in output
    assert "KERNEL_TRACE_CONTRADICTED" in output
