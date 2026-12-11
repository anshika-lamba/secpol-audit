"""Tests for the reproducible external-policy audit report."""
from __future__ import annotations

import hashlib

from scripts.audit_external_qnx_policies import build_report


def test_external_policy_report_contains_findings_and_verified_static_deltas() -> None:
    report = build_report()

    assert report["schema_version"] == 1
    assert report["execution_scope"].startswith("host-side only")
    assert {item["id"] for item in report["policies"]} == {
        "prudence-rover",
        "ephemeral-v2v-j24",
    }
    for item in report["policies"]:
        assert item["before"]["type_count"] > 0
        assert isinstance(item["before"]["findings"], list)
        assert item["remediation"]["verified_zero_escalation"] is True
        assert item["invariants"]["remediation_reports_zero_chains"] is True
        assert item["invariants"]["reanalyzed_zero_escalation_paths"] is True
        assert item["invariants"]["review_edges_preserved"] is True
        assert item["after"]["escalation_paths"] == []
        assert "QNX secpolcompile" in " ".join(item["limitations"])



def test_external_policy_report_writes_hashed_remediation_outputs(tmp_path) -> None:
    report = build_report(tmp_path)

    for item in report["policies"]:
        output = tmp_path / item["remediation"]["fixed_policy_file"]
        assert output.is_file()
        digest = hashlib.sha256(output.read_bytes()).hexdigest()
        assert digest == item["remediation"]["fixed_policy_sha256"]
        assert item["after"]["escalation_paths"] == []
        assert item["invariants"]["review_edges_preserved"] is True
