"""Tests for the differential benchmark and for the defects it found."""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

import pytest

from secpol_audit import bench, cli
from secpol_audit.parser_secpol import parse_secpol_text
from secpol_audit.paths import analyze_paths
from secpol_audit.remediate import remediate_policy_text

REPO_ROOT = Path(__file__).resolve().parents[1]


def _chain_policy(n: int) -> str:
    lines = [f"type t{i}_t;" for i in range(n)]
    for i in range(n - 1):
        lines.append(f"allow t{i}_t self:ability {{\n settypeid:t{i + 1}_t\n}};")
    lines.append(f"allow t{n - 1}_t self:ability {{\n nonroot\n mem_phys:0xfe000000-0xfe010000\n io\n}};")
    return "\n".join(lines) + "\n"


# --- the benchmark itself ---------------------------------------------------


def test_benchmark_passes_on_current_analyzer() -> None:
    rep = bench.run_benchmark(seed=7, cases=80, fuzz_rounds=120, cli_rounds=12, corpus_dir=REPO_ROOT / "examples")
    assert rep["verdict"] == "PASS", rep["failures"][:3]
    assert rep["detection"]["false_negative"] == 0 and rep["detection"]["false_positive"] == 0
    assert rep["remediation"]["unsound"] == 0
    assert rep["remediation"]["suboptimal"] == 0
    assert rep["deepest_required_hops"] > 6, "stress mode must exceed the display depth"
    assert rep["fuzz"]["secpol"]["unhandled"] == 0
    assert rep["fuzz"]["cli"]["unhandled"] == 0


def test_benchmark_is_reproducible_for_a_seed() -> None:
    a = bench.run_benchmark(seed=3, cases=25, fuzz_rounds=30, cli_rounds=3)
    b = bench.run_benchmark(seed=3, cases=25, fuzz_rounds=30, cli_rounds=3)
    for rep in (a, b):
        rep.pop("elapsed_seconds")
        for part in rep["fuzz"].values():
            part.pop("slowest_case_seconds")
    assert a == b


# --- the harness must be able to fail (otherwise a green run means nothing) --


def test_harness_flags_a_tool_that_truncates_long_chains(monkeypatch) -> None:
    real = bench.analyze_paths

    def truncating(policy, **kw):
        res = real(policy, **kw)
        res.escalation_paths = [p for p in res.escalation_paths if p.hops <= 2]
        return res

    monkeypatch.setattr(bench, "analyze_paths", truncating)
    r = bench.evaluate_case(7_000_003, brute_force=False, max_types=13, chain=True)
    assert r.fn > 0


def test_harness_flags_a_remediation_that_changes_nothing(monkeypatch) -> None:
    real = bench.remediate_policy_text

    def noop(text, path="<m>", **kw):
        return dataclasses.replace(real(text, path, **kw), fixed_text=text, cut_edges=[])

    monkeypatch.setattr(bench, "remediate_policy_text", noop)
    results = [bench.evaluate_case(1_000_000 + i) for i in range(40)]
    assert any(r.sound is False for r in results)


def test_harness_flags_a_remediation_that_deletes_unrelated_rules(monkeypatch) -> None:
    real = bench.remediate_policy_text

    def vandal(text, path="<m>", **kw):
        r = real(text, path, **kw)
        kept = "\n".join(l for l in r.fixed_text.splitlines() if "channel connect" not in l)
        return dataclasses.replace(r, fixed_text=kept + "\n")

    monkeypatch.setattr(bench, "remediate_policy_text", vandal)
    results = [bench.evaluate_case(1_000_000 + i) for i in range(60)]
    assert any(r.preserved is False for r in results)


# --- oracle self-tests ------------------------------------------------------


def test_oracle_min_cut_on_a_known_graph() -> None:
    m = bench.Model(types=["a_t", "b_t", "c_t"], privs={"a_t": set(), "b_t": set(), "c_t": {"io"}})
    m.settype = {("a_t", "b_t"), ("b_t", "c_t"), ("a_t", "c_t")}
    assert bench.escalating_pairs(m.types, m.privs, m.edges()) == {("a_t", "c_t"), ("b_t", "c_t")}
    weight, cut = bench.oracle_min_cut(m, None)
    assert weight == 20 and set(cut) == {("a_t", "c_t"), ("b_t", "c_t")}


def test_text_reader_understands_both_ability_forms() -> None:
    text = "type a_t;\ntype b_t;\nallow a_t self:ability io;\nallow b_t self:ability {\n nonroot\n mem_phys:0x1-0x2\n settypeid:a_t\n};\n"
    m = bench.read_model_from_text(text)
    assert m.privs["a_t"] == {"io"} and m.privs["b_t"] == {"mem_phys"}
    assert m.settype == {("b_t", "a_t")}


# --- regressions for defects found by the benchmark -------------------------


def test_nine_hop_chain_is_not_silently_truncated() -> None:
    """Before the completeness pass, t0..t2 were reported as safe (display depth is 6)."""
    pol = parse_secpol_text(_chain_policy(10), "chain")
    res = analyze_paths(pol)
    assert [p.nodes[0] for p in res.escalation_paths] == ["t0_t"]
    assert res.escalation_paths[0].hops == 9
    assert analyze_paths(pol, from_type="t0_t").escalation_paths, "t0 must be reported as able to escalate"
    f = [x for x in res.findings if x.rule_id == "ESCALATION_CHAIN"]
    assert f and f[0].metadata["beyond_display_depth"] is True


def test_short_chain_is_unchanged_by_completeness_pass() -> None:
    res = analyze_paths(parse_secpol_text(_chain_policy(4), "short"))
    assert [p.hops for p in res.escalation_paths] == [3]
    assert res.findings[0].metadata["beyond_display_depth"] is False


def test_remediation_of_a_long_chain_is_sound() -> None:
    r = remediate_policy_text(_chain_policy(12), "chain")
    assert r.before_chains == 1 and r.after_chains == 0


@pytest.mark.parametrize("seed", [1_000_203, 1_000_224, 1_000_254, 1_000_589])
def test_min_cut_has_no_redundant_edge(seed: int) -> None:
    """These seeds produced a cut with one redundant extra edge before reverse-delete."""
    r = bench.evaluate_case(seed)
    assert r.optimal is True, r.detail
    assert r.sound is True


# --- fail-closed top-level handler ------------------------------------------


def test_internal_error_exits_2_not_1(tmp_path, monkeypatch, capsys) -> None:
    pol = tmp_path / "p.secpol"
    pol.write_text("type a_t;\n")

    def boom(*a, **k):
        raise RuntimeError("synthetic bug")

    monkeypatch.setattr(cli, "run_all_checks", boom)
    assert cli.main(["check", str(pol), "--no-secpolcompile"]) == 2
    assert "INTERNAL_ERROR" in capsys.readouterr().err
    monkeypatch.setenv("SECPOL_AUDIT_DEBUG", "1")
    with pytest.raises(RuntimeError):
        cli.main(["check", str(pol), "--no-secpolcompile"])


def test_bench_cli_exit_code_and_json(tmp_path) -> None:
    out = tmp_path / "bench.json"
    code = cli.main(["bench", "--cases", "15", "--fuzz-rounds", "20", "--cli-rounds", "3", "--format", "json", "-o", str(out)])
    assert code == 0
    import json

    rep = json.loads(out.read_text())
    assert rep["schema"] == bench.BENCH_SCHEMA and rep["verdict"] == "PASS"
