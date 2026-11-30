from __future__ import annotations

import json
import re
from pathlib import Path

from harness.generate_blast_explorer import (
    build_blast_explorer_html,
    build_blast_scenario_pairs,
)

ROOT = Path(__file__).resolve().parents[1]


def test_blast_explorer_uses_four_complete_captured_scenarios() -> None:
    pairs = build_blast_scenario_pairs(ROOT)
    assert [pair["id"] for pair in pairs] == ["m3", "adas"]
    expected = {
        "m3": (12, "ivi_ui_t -> diag_helper_t -> can_hal_t"),
        "adas": (16, None),
    }
    for pair in pairs:
        count, expected_chain = expected[pair["id"]]
        for side in ("before", "after"):
            report = pair[side]
            completeness = report["completeness"]
            assert completeness["result"] == "COMPLETE"
            assert completeness["probes_total"] == count
            assert completeness["probes_completed"] == count
            assert completeness["kernel_events_correlated"] == count
            assert completeness["dropped_events"] == 0
            assert completeness["mismatches"] == 0
            assert report["receipts"]
        if expected_chain:
            assert expected_chain in pairs[0]["before"]["origins"]["ivi_ui_t"]["escalation_chains"]
            assert pairs[0]["after"]["origins"]["ivi_ui_t"]["escalation_chains"] == []


def test_blast_explorer_html_exposes_scenario_switching_and_keeps_evidence_semantics() -> None:
    page = build_blast_explorer_html(ROOT)
    assert 'id="scenario-pills"' in page
    assert "M3 · Vulnerable / remediated" in page
    assert "ADAS · Vulnerable / remediated" in page
    assert "OBSERVED_AND_CORRELATED" in page
    assert "SYSCALL_ONLY_UNOBSERVABLE" in page
    assert "STATIC_ONLY" in page
    assert "Verbatim QEMU Serial Log Lines" in page
    assert "https://" not in page
    assert "http://" not in page
    assert not re.search(r"<script[^>]+src\\s*=", page, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href\\s*=", page, re.IGNORECASE)
    # The embedded scenario snapshot must be portable, not tied to a build-machine path.
    assert str(ROOT.resolve()) not in page
