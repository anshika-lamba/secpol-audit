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
        "adas": (16, "ivi_ui_t -> diag_helper_t -> can_hal_t"),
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
        assert expected_chain in pair["before"]["origins"]["ivi_ui_t"]["escalation_chains"]
        assert pair["after"]["origins"]["ivi_ui_t"]["escalation_chains"] == []


def test_blast_explorer_html_exposes_scenario_switching_and_keeps_evidence_semantics() -> None:
    page = build_blast_explorer_html(ROOT)
    assert 'id="scenario-pills"' in page
    assert "M3 · Vulnerable / remediated" in page
    assert "ADAS · Vulnerable / remediated" in page
    assert "OBSERVED_AND_CORRELATED" in page
    assert "SYSCALL_ONLY_UNOBSERVABLE" in page
    assert "STATIC_ONLY" in page
    assert "Verbatim QEMU Serial Log Lines" in page
    assert 'role="button" tabindex="0" aria-label="Inspect' in page
    assert "COMPROMISED ORIGIN" in page
    assert "1 HOP AWAY" in page
    assert "2 HOPS AWAY" in page
    assert "3+ HOPS / SINKS" in page
    assert "Hop-by-hop blast radius" in page
    assert 'event.key === "Enter" || event.key === " "' in page
    assert '["ALLOW", "OK"].includes(val)' in page
    assert '["DENY", "DENY_POLICY", "DENY_ABILITY", "CONTRADICTED"].includes(val)' in page
    assert "https://" not in page
    assert "http://" not in page
    assert not re.search(r"<script[^>]+src\s*=", page, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href\s*=", page, re.IGNORECASE)
    # The embedded scenario snapshot must be portable, not tied to a build-machine path.
    assert str(ROOT.resolve()) not in page


def test_committed_blast_explorer_contains_all_four_capture_reports() -> None:
    page = (ROOT / "docs" / "blast-explorer.html").read_text(encoding="utf-8")
    marker = "const BLAST_DATA = "
    start = page.index(marker) + len(marker)
    depth = 0
    in_string = False
    escaped = False
    end = -1
    for index in range(start, len(page)):
        char = page[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index + 1
                break
    assert end > start
    payload = json.loads(page[start:end])
    assert [item["id"] for item in payload["scenarios"]] == ["m3", "adas"]
    for pair, count in zip(payload["scenarios"], (12, 16), strict=True):
        for side in ("before", "after"):
            completeness = pair[side]["completeness"]
            assert completeness["result"] == "COMPLETE"
            assert completeness["probes_total"] == count
            assert completeness["probes_completed"] == count
            assert completeness["kernel_events_correlated"] == count
            assert completeness["dropped_events"] == 0
            assert completeness["mismatches"] == 0
