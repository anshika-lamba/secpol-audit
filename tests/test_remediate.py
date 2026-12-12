"""Tests for Edmonds-Karp weighted min-cut auto-remediation (`secpol_audit.remediate` + `fix` CLI)."""

from __future__ import annotations

import json
from pathlib import Path

from secpol_audit.checks import run_all_checks
from secpol_audit.cli import main
from secpol_audit.compile_wrap import CompileResult
import secpol_audit.cli as cli_module
from secpol_audit.parser_secpol import parse_secpol_text
from secpol_audit.paths import analyze_paths
import secpol_audit.remediate as remediate_module
from secpol_audit.remediate import _edmonds_karp_min_cut, compute_min_cut_edges, remediate_policy_text

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_edmonds_karp_min_cut_bottleneck_and_diamond() -> None:
    # Diamond graph where bottleneck edge (b -> d, cap 5) + (c -> d, cap 4) = 9 < (a->b 20 + a->c 20)
    caps = {
        ("S", "a"): 10**9,
        ("a", "b"): 20,
        ("a", "c"): 20,
        ("b", "d"): 5,
        ("c", "d"): 4,
        ("d", "T"): 10**9,
    }
    flow, cut = _edmonds_karp_min_cut(caps, "S", "T")
    assert flow == 9
    assert sorted(cut) == [("b", "d"), ("c", "d")]


def test_edmonds_karp_min_cut_disconnected_returns_zero() -> None:
    caps = {
        ("S", "a"): 10**9,
        ("b", "T"): 10**9,
    }
    flow, cut = _edmonds_karp_min_cut(caps, "S", "T")
    assert flow == 0
    assert cut == []


def test_min_cut_keeps_cutting_unprotected_paths_when_another_path_is_protected() -> None:
    policy_text = """
type low_protected_t;
type low_cut_t;
type protected_sink_t;
type cut_sink_t;

allow protected_sink_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow cut_sink_t self:ability { nonroot io };
allow low_protected_t self:ability { nonroot settypeid:protected_sink_t };
allow low_cut_t self:ability { nonroot settypeid:cut_sink_t };
"""
    policy = parse_secpol_text(policy_text, "protected_and_cuttable.secpol")
    analysis = analyze_paths(policy)
    cuts = compute_min_cut_edges(
        policy,
        analysis,
        protected_edges={("low_protected_t", "protected_sink_t")},
    )
    cut_pairs = {(edge.source, edge.target) for edge in cuts}
    assert ("low_cut_t", "cut_sink_t") in cut_pairs
    assert ("low_protected_t", "protected_sink_t") not in cut_pairs


def test_min_cut_disconnects_mutually_escalating_privilege_cycle() -> None:
    # The two nodes carry incomparable privilege sets. Each transition therefore
    # exposes a strictly new capability when the other node is reached.
    policy_text = """
type alpha_t;
type beta_t;

allow alpha_t self:ability { nonroot io settypeid:beta_t };
allow beta_t self:ability { nonroot mem_phys:0x1000-0x2000 settypeid:alpha_t };
"""
    policy = parse_secpol_text(policy_text, "mutual_privilege_cycle.secpol")
    before = analyze_paths(policy)
    assert before.escalation_paths

    cuts = compute_min_cut_edges(policy, before)
    assert {(edge.source, edge.target) for edge in cuts} == {
        ("alpha_t", "beta_t"),
        ("beta_t", "alpha_t"),
    }

    result = remediate_policy_text(policy_text, "mutual_privilege_cycle.secpol")
    assert result.after_chains == 0
    assert analyze_paths(
        parse_secpol_text(result.fixed_text, "mutual_privilege_cycle.secpol")
    ).escalation_paths == []


def test_iterative_remediation_preserves_uncut_expanded_derive_pairs(monkeypatch) -> None:
    policy_text = """
attribute source_group;
type source_a_t, source_group;
type source_b_t, source_group;
attribute target_group;
type privileged_t, target_group;
type ordinary_t, target_group;
type bridge_t;
type high_sink_t;

allow privileged_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow source_b_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow high_sink_t self:ability { nonroot io };
allow source_a_t self:ability { nonroot settypeid:bridge_t };
allow bridge_t self:ability { nonroot settypeid:high_sink_t };
allow source_group self:ability { nonroot settypeid:target_group };
derive_type source_group -t target_group;
"""
    calls = 0

    def staged_min_cut(policy, path_res, **kwargs):
        nonlocal calls
        del policy, path_res, kwargs
        calls += 1
        if calls == 1:
            return [
                remediate_module.CutEdge(
                    source="bridge_t",
                    target="high_sink_t",
                    weight=10,
                    kinds=("settypeid",),
                )
            ]
        if calls == 2:
            return [
                remediate_module.CutEdge(
                    source="source_a_t",
                    target="privileged_t",
                    weight=15,
                    kinds=("derive_type",),
                )
            ]
        return []

    monkeypatch.setattr(remediate_module, "compute_min_cut_edges", staged_min_cut)
    result = remediate_policy_text(policy_text, "iterative_derive_preservation.secpol")

    assert calls == 2
    assert result.after_chains == 0
    assert "derive_type source_a_t -t ordinary_t;" in result.fixed_text
    assert "derive_type source_b_t -t ordinary_t;" in result.fixed_text
    # The unrelated source_b_t -> privileged_t pair is non-escalating and must
    # remain even though the same source statement also contained the cut pair.
    assert "derive_type source_b_t -t privileged_t;" in result.fixed_text
    assert "derive_type source_a_t -t privileged_t;" not in result.fixed_text


def test_remediate_adas_12svc_cuts_min_edge_and_preserves_review_edges() -> None:
    src_path = REPO_ROOT / "examples/adas_12svc.secpol"
    orig_text = src_path.read_text(encoding="utf-8")
    before_pol = parse_secpol_text(orig_text, str(src_path))
    before_paths = analyze_paths(before_pol)

    res = remediate_policy_text(orig_text, str(src_path))
    assert not res.already_clean
    assert res.before_chains == 2
    assert res.after_chains == 0
    assert [(c.source, c.target) for c in res.cut_edges] == [("diag_helper_t", "can_hal_t")]
    assert res.total_cut_weight == 10
    assert res.preserved_review_edges == len(before_paths.review_edges)
    # Channel connect review-only edge must remain untouched in fixed text
    assert "allow ivi_ui_t diag_helper_t : channel connect;" in res.fixed_text
    assert "settypeid:can_hal_t" not in res.fixed_text
    # Orphaned gain_priv entries must be pruned
    assert "gain_priv:mem_phys,io" not in res.fixed_text
    assert "gain_priv:pathspace,settypeid" not in res.fixed_text

    # Re-parse and verify 0 escalation chains remain
    after_pol = parse_secpol_text(res.fixed_text, str(src_path))
    after_findings, after_paths = run_all_checks(after_pol)
    assert after_paths.escalation_paths == []
    assert not any(f.rule_id == "ESCALATION_CHAIN" for f in after_findings)


def test_remediate_m3_2hop_escalate_achieves_zero_chains() -> None:
    src_path = REPO_ROOT / "qnx_demo/mutants/M3_2hop_escalate.secpol"
    orig_text = src_path.read_text(encoding="utf-8")

    res = remediate_policy_text(orig_text, str(src_path))
    assert res.before_chains == 2
    assert res.after_chains == 0
    assert [(c.source, c.target) for c in res.cut_edges] == [("diag_helper_t", "can_hal_t")]
    assert "allow ivi_ui_t diag_helper_t : channel connect;" in res.fixed_text
    assert "allow planner_t can_hal_t : channel connect;" in res.fixed_text
    assert "--- a/" in res.unified_diff
    assert "+++ b/" in res.unified_diff

    after_pol = parse_secpol_text(res.fixed_text, str(src_path))
    assert analyze_paths(after_pol).escalation_paths == []


def test_remediate_already_clean_policy_is_noop() -> None:
    src_path = REPO_ROOT / "examples/adas_12svc_fixed.secpol"
    orig_text = src_path.read_text(encoding="utf-8")

    res = remediate_policy_text(orig_text, str(src_path))
    assert res.already_clean is True
    assert res.before_chains == 0
    assert res.after_chains == 0
    assert res.cut_edges == []
    assert res.unified_diff == ""
    assert res.fixed_text == orig_text


def test_remediate_diamond_multi_path_disconnects_all_branches() -> None:
    policy_text = """
type ui_t;
type mid_a_t;
type mid_b_t;
type hal_t;

allow hal_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow mid_a_t self:ability { nonroot settypeid:hal_t };
allow mid_b_t self:ability { nonroot settypeid:hal_t };
allow ui_t self:ability { nonroot settypeid:mid_a_t,mid_b_t };
allow ui_t hal_t : channel connect;
"""
    res = remediate_policy_text(policy_text, "diamond.secpol")
    assert res.before_chains >= 2
    assert res.after_chains == 0
    cut_pairs = {(c.source, c.target) for c in res.cut_edges}
    assert cut_pairs == {("mid_a_t", "hal_t"), ("mid_b_t", "hal_t")}
    # REVIEW_ONLY channel connect edge MUST survive untouched
    assert "allow ui_t hal_t : channel connect;" in res.fixed_text


def test_remediate_multi_tier_sink_chain_resolves_iteratively() -> None:
    # low_t -> mid_priv_t (io) -> high_priv_t (io + mem_phys)
    policy_text = """
type low_t;
type mid_priv_t;
type high_priv_t;

allow high_priv_t self:ability { nonroot mem_phys:0x1000-0x2000 io };
allow mid_priv_t self:ability { nonroot io settypeid:high_priv_t };
allow low_t self:ability { nonroot settypeid:mid_priv_t };
"""
    res = remediate_policy_text(policy_text, "multitier.secpol")
    assert res.before_chains >= 1
    assert res.after_chains == 0
    cut_pairs = {(c.source, c.target) for c in res.cut_edges}
    assert ("mid_priv_t", "high_priv_t") in cut_pairs
    assert ("low_t", "mid_priv_t") in cut_pairs
    # mid_priv_t must still keep its own `io` ability
    after_pol = parse_secpol_text(res.fixed_text, "multitier.secpol")
    assert analyze_paths(after_pol).escalation_paths == []
    assert "io" in res.fixed_text


def test_remediate_derive_type_and_default_spawn_type_edges() -> None:
    policy_text = """
type ui_t;
type helper_t;
type hal_t;

allow hal_t self:ability { nonroot mac_policy };
default_spawn_type ui_t helper_t;
derive_type helper_t -t hal_t;
allow helper_t self:ability { nonroot settypeid:hal_t };
"""
    res = remediate_policy_text(policy_text, "derive.secpol")
    assert res.before_chains >= 1
    assert res.after_chains == 0
    assert "derive_type" not in res.fixed_text
    assert "settypeid:hal_t" not in res.fixed_text
    assert analyze_paths(parse_secpol_text(res.fixed_text, "derive.secpol")).escalation_paths == []


def test_remediate_preserves_uncut_derive_type_attribute_targets() -> None:
    policy_text = """
attribute source_group;
type source_a_t, source_group;
type source_b_t, source_group;
attribute target_group;
type privileged_t, target_group;
type ordinary_t, target_group;

allow privileged_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow source_group self:ability { nonroot settypeid:target_group };
derive_type source_group -t target_group;
"""
    result = remediate_policy_text(policy_text, "derive_multi_target.secpol")
    assert result.before_chains >= 1
    assert result.after_chains == 0
    assert "derive_type source_a_t -t ordinary_t;" in result.fixed_text
    assert "derive_type source_b_t -t ordinary_t;" in result.fixed_text
    assert "derive_type source_a_t -t privileged_t;" not in result.fixed_text
    assert "derive_type source_b_t -t privileged_t;" not in result.fixed_text


def test_remediate_preserves_uncut_default_spawn_attribute_targets() -> None:
    policy_text = """
attribute source_group;
type source_a_t, source_group;
type source_b_t, source_group;
attribute target_group;
type privileged_t, target_group;
type ordinary_t, target_group;

allow privileged_t self:ability { nonroot mem_phys:0x1000-0x2000 };
default_spawn_type source_group target_group;
"""
    result = remediate_policy_text(policy_text, "spawn_multi_target.secpol")
    assert result.before_chains >= 1
    assert result.after_chains == 0
    assert "default_spawn_type source_a_t ordinary_t;" in result.fixed_text
    assert "default_spawn_type source_b_t ordinary_t;" in result.fixed_text
    assert "default_spawn_type source_a_t privileged_t;" not in result.fixed_text
    assert "default_spawn_type source_b_t privileged_t;" not in result.fixed_text


def test_remediate_preserves_unaffected_member_of_shared_attribute() -> None:
    policy_text = """
attribute helper_a;
type good_helper_t, helper_a;
type bad_helper_t, helper_a;
type sink_t;
type safe_t;

allow sink_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow helper_a self:ability { nonroot settypeid:safe_t };
allow bad_helper_t self:ability { nonroot settypeid:sink_t };
"""
    res = remediate_policy_text(policy_text, "attr_split.secpol")
    assert res.before_chains == 1
    assert res.after_chains == 0
    assert "settypeid:safe_t" in res.fixed_text
    assert "settypeid:sink_t" not in res.fixed_text


def test_remediate_splits_attribute_when_only_one_member_is_cut() -> None:
    policy_text = """
attribute grp_a;
type low_t, grp_a;
type already_priv_t, grp_a;
type sink_t;

allow sink_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow already_priv_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow grp_a self:ability { nonroot settypeid:sink_t };
"""
    res = remediate_policy_text(policy_text, "attr_member.secpol")
    assert res.before_chains == 1
    assert res.after_chains == 0
    # low_t loses settypeid:sink_t while already_priv_t (same privilege) keeps its rule
    after_pol = parse_secpol_text(res.fixed_text, "attr_member.secpol")
    assert analyze_paths(after_pol).escalation_paths == []


def test_remediate_never_cuts_review_only_channel_connect() -> None:
    policy_text = """
type ui_t;
type hal_t;

allow_attach hal_t /dev/can_ctrl;
allow hal_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow ui_t hal_t : channel connect;
"""
    res = remediate_policy_text(policy_text, "review_only.secpol")
    assert res.already_clean is True
    assert res.cut_edges == []
    assert res.preserved_review_edges == 1
    assert "allow ui_t hal_t : channel connect;" in res.fixed_text


def test_cli_fix_out_patch_json_and_error_exit_codes(tmp_path: Path, capsys) -> None:
    fixed_out = tmp_path / "adas_remediated.secpol"
    rc = main(
        [
            "fix",
            str(REPO_ROOT / "examples/adas_12svc.secpol"),
            "--ifs",
            str(REPO_ROOT / "examples/adas_12svc.ifs"),
            "--out",
            str(fixed_out),
            "--format",
            "json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["verified_zero_escalation"] is True
    assert payload["before_escalation_chains"] == 2
    assert payload["after_escalation_chains"] == 0
    assert fixed_out.is_file()
    assert analyze_paths(parse_secpol_text(fixed_out.read_text(encoding="utf-8"), str(fixed_out))).escalation_paths == []

    # --patch mode prints unified diff and exits 0
    rc_patch = main(["fix", str(REPO_ROOT / "qnx_demo/mutants/M3_2hop_escalate.secpol"), "--patch"])
    patch_out = capsys.readouterr().out
    assert rc_patch == 0
    assert "--- a/" in patch_out
    assert "-    settypeid:can_hal_t" in patch_out

    # Already-clean policy exits 0
    rc_clean = main(["fix", str(REPO_ROOT / "examples/adas_12svc_fixed.secpol")])
    clean_out = capsys.readouterr().out
    assert rc_clean == 0
    assert "ALREADY CLEAN" in clean_out

    # Parse error -> exit 2
    bad_pol = tmp_path / "bad.secpol"
    bad_pol.write_text("type broken_no_semi\n", encoding="utf-8")
    rc_bad = main(["fix", str(bad_pol)])
    assert rc_bad == 2

    # Missing file -> exit 2
    rc_missing = main(["fix", str(tmp_path / "does_not_exist.secpol")])
    assert rc_missing == 2



def test_cli_fix_fails_closed_without_overwriting_output_when_chains_remain(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    source = REPO_ROOT / "examples/adas_12svc.secpol"
    destination = tmp_path / "must_stay_unchanged.secpol"
    sentinel = "do not overwrite this file\\n"
    destination.write_text(sentinel, encoding="utf-8")

    # Simulate an unrepairable/protected-edge case: the analyzer still sees the
    # original escalation, but the cut engine cannot offer a safe cut.
    monkeypatch.setattr(remediate_module, "compute_min_cut_edges", lambda *args, **kwargs: [])
    rc = main(["fix", str(source), "--out", str(destination), "--format", "json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    assert rc == 1
    assert payload["verified_zero_escalation"] is False
    assert payload["after_escalation_chains"] > 0
    assert payload["write_blocked"] is True
    assert "written_to" not in payload
    assert destination.read_text(encoding="utf-8") == sentinel
    assert "No policy output was written" in captured.err

    # A partial diff must not be emitted as an applyable patch either.
    rc_patch = main(["fix", str(source), "--patch"])
    patch_out = capsys.readouterr()
    assert rc_patch == 1
    assert patch_out.out.startswith("# ERROR: remediation incomplete")
    assert "Patch withheld" in patch_out.out

def test_remediate_idempotent_on_second_pass() -> None:
    src_path = REPO_ROOT / "examples/adas_12svc.secpol"
    first = remediate_policy_text(src_path.read_text(encoding="utf-8"), str(src_path))
    assert first.after_chains == 0
    second = remediate_policy_text(first.fixed_text, str(src_path))
    assert second.already_clean is True
    assert second.cut_edges == []
    assert second.unified_diff == ""


def test_remediate_m3_sentry_escalate_preserves_custom_sentry_class() -> None:
    src_path = REPO_ROOT / "qnx_demo/mutants/M3_sentry_escalate.secpol"
    res = remediate_policy_text(src_path.read_text(encoding="utf-8"), str(src_path))
    assert res.before_chains == 2
    assert res.after_chains == 0
    assert "class sentry { read_events };" in res.fixed_text
    assert "allow audit_reader_t secpol_sentry_t : sentry read_events;" in res.fixed_text
    assert "allow_attach secpol_sentry_t /dev/name/local/_tracelog;" in res.fixed_text


def test_remediate_partial_gain_priv_pruning_keeps_reachable_nonpriv_ability() -> None:
    policy_text = """
type ui_t;
type helper_t;
type hal_t;

allow hal_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow helper_t self:ability { nonroot public_channel settypeid:hal_t };
allow ui_t self:ability { nonroot settypeid:helper_t gain_priv:mem_phys,public_channel };
"""
    res = remediate_policy_text(policy_text, "partial_gp.secpol")
    assert res.after_chains == 0
    assert "mem_phys" not in res.fixed_text.split("allow ui_t")[1]
    assert "gain_priv:public_channel" in res.fixed_text

def test_remediate_prunes_gain_priv_per_concrete_type_in_shared_attribute() -> None:
    policy_text = """
attribute grp;
type source_a_t, grp;
type source_b_t, grp;
type helper_t;
type bad_t;
type sink_t;

allow helper_t self:ability { nonroot public_channel };
allow source_a_t self:ability { nonroot settypeid:helper_t };
allow grp self:ability { nonroot gain_priv:public_channel };
allow sink_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow bad_t self:ability { nonroot settypeid:sink_t };
"""
    res = remediate_policy_text(policy_text, "shared_gain_priv.secpol")
    assert res.before_chains == 1
    assert res.after_chains == 0

    after_policy = parse_secpol_text(res.fixed_text, "shared_gain_priv.secpol")
    source_a = [
        spec
        for rule in after_policy.ability_rules
        if any(t == "source_a_t" for src in rule.sources for t, _ in after_policy.expand_subject(src))
        for spec in rule.abilities
    ]
    source_b = [
        spec
        for rule in after_policy.ability_rules
        if any(t == "source_b_t" for src in rule.sources for t, _ in after_policy.expand_subject(src))
        for spec in rule.abilities
    ]
    assert any(spec.name == "gain_priv" and "public_channel" in spec.args for spec in source_a)
    assert not any(spec.name == "gain_priv" for spec in source_b)


def test_cli_fix_compile_skip_fails_closed_and_preserves_destination(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    source = REPO_ROOT / "examples/adas_12svc.secpol"
    destination = tmp_path / "existing.secpol"
    sentinel = "keep existing output untouched\n"
    destination.write_text(sentinel, encoding="utf-8")
    monkeypatch.setattr(
        cli_module,
        "run_secpolcompile",
        lambda *args, **kwargs: CompileResult(
            status="skipped", binary=None, returncode=None, stdout="", stderr="",
            message="compiler unavailable",
        ),
    )

    rc = main([
        "fix", str(source), "--verify-compile", "--out", str(destination),
        "--format", "json",
    ])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 1
    assert payload["compile_verification"]["status"] == "skipped"
    assert payload["write_blocked"] is True
    assert destination.read_text(encoding="utf-8") == sentinel
    assert "No policy output was written" in captured.err


def test_cli_fix_compile_pass_allows_verified_candidate_output(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    source = REPO_ROOT / "examples/adas_12svc.secpol"
    destination = tmp_path / "compiled_candidate.secpol"
    seen = {}

    def fake_compile(candidate_path, **kwargs):
        seen["candidate"] = Path(candidate_path).read_text(encoding="utf-8")
        return CompileResult(
            status="pass", binary="/fake/secpolcompile", returncode=0,
            stdout="", stderr="", message="compiled", output_size=128,
        )

    monkeypatch.setattr(cli_module, "run_secpolcompile", fake_compile)
    rc = main([
        "fix", str(source), "--verify-compile", "--out", str(destination),
        "--format", "json",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["compile_verification"]["status"] == "pass"
    assert destination.read_text(encoding="utf-8") == seen["candidate"]
    assert "settypeid:can_hal_t" not in seen["candidate"]


def test_ability_formatter_preserves_qnx_negative_exclusion() -> None:
    ir = parse_secpol_text(
        "type root_t; allow root_t self:ability { default_priv -mem_phys };",
        "negative-ability.secpol",
    )
    excluded = next(spec for spec in ir.ability_rules[0].abilities if spec.excluded)
    assert remediate_module._format_ability_spec(excluded) == "-mem_phys"


def test_ability_rule_renderer_preserves_sticky_nonroot_boundary() -> None:
    ir = parse_secpol_text(
        "type svc_t; allow svc_t self:ability { io nonroot mem_phys:0 pathspace };",
        "sticky-nonroot.secpol",
    )
    rendered = remediate_module._render_ability_rule(
        ["svc_t"], list(ir.ability_rules[0].abilities)
    )
    reparsed = parse_secpol_text(
        f"type svc_t; {rendered}", "rendered-sticky-nonroot.secpol"
    )
    specs = {spec.name: spec for spec in reparsed.ability_rules[0].abilities}
    assert "nonroot" not in specs["io"].modifiers
    assert "nonroot" in specs["mem_phys"].modifiers
    assert "nonroot" in specs["pathspace"].modifiers
