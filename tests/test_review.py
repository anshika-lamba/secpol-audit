"""Contract tests for the evidence-grounded reviewer."""
from __future__ import annotations

import json
from pathlib import Path

from secpol_audit import cli
from secpol_audit.review import REVIEW_SCHEMA, build_review

ROOT = Path(__file__).resolve().parents[1]
VULNERABLE = ROOT / "examples/adas_12svc.secpol"
IFS = ROOT / "examples/adas_12svc.ifs"


def test_review_marks_static_findings_for_review_and_never_claims_runtime() -> None:
    report = build_review(VULNERABLE, ifs_path=IFS)
    assert report["schema"] == REVIEW_SCHEMA
    assert report["decision"] == "NEEDS_REVIEW"
    assert report["summary"]["findings"] > 0
    assert report["scope"]["runtime_evidence"] == "NOT_PROVIDED"
    assert report["scope"]["qnx_target_execution"] is False
    assert all(item["grounded"] for item in report["explanations"])
    assert all(item["source"] == "template" for item in report["explanations"])


def test_clean_policy_pass_is_narrow_and_not_a_security_claim(tmp_path: Path) -> None:
    policy = tmp_path / "clean.secpol"
    policy.write_text("type clean_t;\\n", encoding="utf-8")
    report = build_review(policy)
    assert report["decision"] == "PASS"
    assert report["summary"]["findings"] == 0
    assert report["explanations"] == []
    assert any("not a proof of security" in item for item in report["limitations"])


def test_review_json_cli_preserves_static_decision(capsys) -> None:
    code = cli.main(["review", str(VULNERABLE), "--ifs", str(IFS), "--format", "json"])
    captured = capsys.readouterr()
    assert code == 1
    report = json.loads(captured.out)
    assert report["decision"] == "NEEDS_REVIEW"
    assert report["scope"]["runtime_evidence"] == "NOT_PROVIDED"


def test_review_missing_policy_fails_closed(capsys, tmp_path: Path) -> None:
    missing = tmp_path / "missing.secpol"
    assert cli.main(["review", str(missing)]) == 2
    assert "policy file not found" in capsys.readouterr().err


def test_model_explanations_cannot_change_decision() -> None:
    report = build_review(VULNERABLE, ifs_path=IFS, provider_name="anthropic", offline=True)
    assert report["decision"] == "NEEDS_REVIEW"
    assert all(item["source"] == "template" for item in report["explanations"])
    assert report["summary"]["findings"] == len(report["findings"])
