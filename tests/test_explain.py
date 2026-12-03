"""The explainer's contract: a model may only cite facts the analyzer produced."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from secpol_audit import cli, explain
from secpol_audit.checks import run_all_checks
from secpol_audit.parser_ifs import parse_ifs_file
from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.remediate import remediate_policy_text

ROOT = Path(__file__).resolve().parents[1]
SECPOL = ROOT / "examples/adas_12svc.secpol"
IFS = ROOT / "examples/adas_12svc.ifs"


def _facts() -> dict:
    pol = parse_secpol_file(SECPOL)
    ifs = parse_ifs_file(IFS)
    findings, paths = run_all_checks(pol, ifs=ifs, include_paths=True)
    remediation = remediate_policy_text(SECPOL.read_text(), str(SECPOL), ifs=ifs)
    return explain.build_facts(
        findings, paths, remediation.cut_edges, sorted(pol.types),
        remediation_verified=remediation.after_chains == 0,
        remediation_after_chains=remediation.after_chains,
    )


def _good(fid: str = "F1") -> dict:
    return {
        "finding": fid,
        "summary": "ivi_ui_t reaches can_hal_t through diag_helper_t.",
        "why_it_matters": "Each hop is allowed on its own, so the combination is easy to miss.",
        "suggested_action": "Cut diag_helper_t -> can_hal_t as the min-cut suggests.",
        "cites": [fid, "P1", "C1"],
    }


def _transport(payload: dict | str, calls: list | None = None):
    text = payload if isinstance(payload, str) else json.dumps(payload)

    def t(url, headers, body):
        if calls is not None:
            calls.append((url, headers, json.loads(body)))
        return json.dumps({"content": [{"type": "text", "text": text}]}).encode()

    return t


# --- validator --------------------------------------------------------------


def test_remediation_facts_distinguish_verified_state_from_proposed_cuts() -> None:
    facts = _facts()
    assert facts["remediation"]["verification"] == "candidate_output_zero_escalation"
    assert facts["remediation"]["after_escalation_chains"] == 0
    assert facts["remediation"]["scope"] == "proposed_in_memory_rewrite"
    assert facts["remediation"]["applied_to_source"] is False
    assert facts["remediation"]["cut_edges_are_recommendations"] is True
    assert all(c["status"] == "proposed_min_cut" for c in facts["cuts"].values())


def test_build_facts_marks_incomplete_candidate_without_claiming_success() -> None:
    pol = parse_secpol_file(SECPOL)
    ifs = parse_ifs_file(IFS)
    findings, paths = run_all_checks(pol, ifs=ifs, include_paths=True)
    remediation = remediate_policy_text(SECPOL.read_text(), str(SECPOL), ifs=ifs)
    facts = explain.build_facts(
        findings, paths, remediation.cut_edges, sorted(pol.types),
        remediation_verified=False, remediation_after_chains=2,
    )
    assert facts["remediation"]["verification"] == "candidate_output_incomplete"
    assert facts["remediation"]["after_escalation_chains"] == 2
    assert facts["remediation"]["applied_to_source"] is False
    assert all(c["status"] == "proposed_min_cut" for c in facts["cuts"].values())


def test_template_items_always_pass_validation() -> None:
    facts = _facts()
    for fid in facts["findings"]:
        assert explain.validate_item(explain.template_item(fid, facts), facts) == [], fid


def test_good_item_is_accepted() -> None:
    assert explain.validate_item(_good(), _facts()) == []


@pytest.mark.parametrize(
    "mutate,needle",
    [
        (lambda d: d.update(cites=["F1", "P9"]), "unknown fact ID"),
        (lambda d: d.update(cites=["P1"]), "must cite its own finding"),
        (lambda d: d.update(finding="F99", cites=["F99"]), "unknown finding ID"),
        (lambda d: d.update(summary="ivi_ui_t reaches secret_root_t via diag_helper_t."), "unknown type 'secret_root_t'"),
        (lambda d: d.update(suggested_action="Remove the rule on /dev/not_in_facts."), "not in the facts"),
        (lambda d: d.update(why_it_matters="It exposes 0xdeadbeef of physical memory."), "number '0xdeadbeef'"),
        (lambda d: d.update(why_it_matters="This has been verified on a QNX target."), "overclaims"),
        (lambda d: d.update(why_it_matters="The path was exploited in QEMU."), "overclaims"),
        (lambda d: d.update(suggested_action="This fix guarantees safety."), "overclaims"),
        (lambda d: d.update(summary=""), "missing or empty"),
        (lambda d: d.update(summary="x" * 2000), "exceeds"),
        (lambda d: d.pop("cites"), "cites must be"),
    ],
)
def test_validator_rejects_each_kind_of_hallucination(mutate, needle) -> None:
    item = _good()
    mutate(item)
    reasons = explain.validate_item(item, _facts())
    assert any(needle in r for r in reasons), reasons


def test_validator_rejects_non_objects() -> None:
    assert explain.validate_item("just a string", _facts()) == ["item is not an object"]


# --- orchestration with a fake API ------------------------------------------


def test_grounded_model_output_is_used() -> None:
    facts = _facts()
    calls: list = []
    prov = explain.AnthropicProvider("m", "k", _transport({"explanations": [_good()]}, calls))
    out = explain.explain_findings(facts, ["F1"], prov, model="m")
    assert out[0]["source"] == "anthropic" and out[0]["grounded"] and not out[0].get("fallback_reason")
    url, headers, body = calls[0]
    assert url == explain.API_URL and headers["x-api-key"] == "k" and body["model"] == "m"
    assert "facts" in body["messages"][0]["content"]


def test_hallucinated_model_output_falls_back_to_the_template_and_says_why() -> None:
    facts = _facts()
    bad = _good()
    bad["summary"] = "ivi_ui_t reaches phantom_t."
    out = explain.explain_findings(facts, ["F1"], explain.AnthropicProvider("m", "k", _transport({"explanations": [bad]})), model="m")
    assert out[0]["source"] == "template"
    assert "unknown type 'phantom_t'" in out[0]["fallback_reason"]
    shown = " ".join(out[0][k] for k in ("summary", "why_it_matters", "suggested_action"))
    assert "phantom_t" not in shown, "the rejected text must never reach the user-facing fields"


def test_missing_finding_in_model_output_gets_a_template() -> None:
    facts = _facts()
    out = explain.explain_findings(facts, ["F1", "F2"], explain.AnthropicProvider("m", "k", _transport({"explanations": [_good("F1")]})), model="m")
    assert [r["source"] for r in out] == ["anthropic", "template"]


@pytest.mark.parametrize("payload", ["not json at all", '{"explanations": "nope"}', "[]"])
def test_malformed_model_output_never_propagates(payload) -> None:
    out = explain.explain_findings(_facts(), ["F1"], explain.AnthropicProvider("m", "k", _transport(payload)), model="m")
    assert out[0]["source"] == "template" and out[0]["fallback_reason"]


def test_markdown_fenced_json_is_accepted() -> None:
    fenced = "```json\n" + json.dumps({"explanations": [_good()]}) + "\n```"
    out = explain.explain_findings(_facts(), ["F1"], explain.AnthropicProvider("m", "k", _transport(fenced)), model="m")
    assert out[0]["source"] == "anthropic"


def test_api_failure_degrades_to_template() -> None:
    def boom(url, headers, body):
        raise explain.ExplainError("Anthropic API unreachable: down")

    out = explain.explain_findings(_facts(), ["F1"], explain.AnthropicProvider("m", "k", boom), model="m")
    assert out[0]["source"] == "template" and "unreachable" in out[0]["fallback_reason"]


def test_cache_enables_offline_replay_and_is_revalidated(tmp_path) -> None:
    facts, cache = _facts(), explain.Cache(tmp_path)
    calls: list = []
    prov = explain.AnthropicProvider("m", "k", _transport({"explanations": [_good()]}, calls))
    explain.explain_findings(facts, ["F1"], prov, cache=cache, model="m")
    assert len(calls) == 1
    offline = explain.AnthropicProvider("m", None, _transport("{}", calls))
    out = explain.explain_findings(facts, ["F1"], offline, cache=cache, offline=True, model="m")
    assert out[0]["source"] == "cache" and len(calls) == 1, "offline replay must not call the API"
    # a tampered cache entry is rejected by the same validator
    key = explain.Cache.key("anthropic", "m", facts, ["F1"])
    entry = json.loads((tmp_path / f"{key}.json").read_text())
    entry["raw"] = entry["raw"].replace("diag_helper_t", "ghost_t", 1)
    (tmp_path / f"{key}.json").write_text(json.dumps(entry))
    out2 = explain.explain_findings(facts, ["F1"], offline, cache=cache, offline=True, model="m")
    assert out2[0]["source"] == "template" and "ghost_t" in out2[0]["fallback_reason"]


def test_offline_without_cache_uses_template_without_network() -> None:
    def never(*a):
        raise AssertionError("network must not be touched offline")

    out = explain.explain_findings(_facts(), ["F1"], explain.AnthropicProvider("m", "k", never), offline=True, model="m")
    assert out[0]["source"] == "template" and out[0]["fallback_reason"] == "offline and not cached"


def test_cache_key_changes_with_facts() -> None:
    f = _facts()
    k1 = explain.Cache.key("anthropic", "m", f, ["F1"])
    f["findings"]["F1"]["message"] += "!"
    assert k1 != explain.Cache.key("anthropic", "m", f, ["F1"])


# --- CLI --------------------------------------------------------------------


def test_cli_template_output_and_json(capsys) -> None:
    assert cli.main(["explain", str(SECPOL), "--ifs", str(IFS)]) == 0
    out = capsys.readouterr().out
    assert "ivi_ui_t -> diag_helper_t -> can_hal_t" in out and "advisory" in out
    assert cli.main(["explain", str(SECPOL), "--ifs", str(IFS), "--format", "json", "--finding", "F1"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [e["finding"] for e in doc["explanations"]] == ["F1"] and doc["facts"]["schema"] == explain.FACTS_SCHEMA


def test_cli_show_prompt_does_not_call_anything(capsys) -> None:
    assert cli.main(["explain", str(SECPOL), "--show-prompt", "--finding", "F1"]) == 0
    out = capsys.readouterr().out
    assert "Use ONLY the JSON facts" in out and '"explain"' in out


def test_cli_anthropic_without_key_exits_2(monkeypatch, capsys) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert cli.main(["explain", str(SECPOL), "--provider", "anthropic"]) == 2
    assert "ANTHROPIC_API_KEY" in capsys.readouterr().err


def test_cli_unknown_finding_id_exits_2(capsys) -> None:
    assert cli.main(["explain", str(SECPOL), "--finding", "F99"]) == 2
    assert "unknown finding ID" in capsys.readouterr().err


def test_cli_clean_policy_has_nothing_to_explain(tmp_path, capsys) -> None:
    p = tmp_path / "ok.secpol"
    p.write_text("type a_t;\n")
    assert cli.main(["explain", str(p)]) == 0
    assert "nothing to explain" in capsys.readouterr().out
