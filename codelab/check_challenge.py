#!/usr/bin/env python3
"""Validate a minimal challenge repair while preserving useful service rules."""
from __future__ import annotations
import argparse
from pathlib import Path
import re
import sys
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from secpol_audit.checks import run_all_checks
from secpol_audit.parser_secpol import parse_secpol_file
BASELINE = ROOT / "codelab/starter/challenge.secpol"
DEFAULT_CANDIDATE = ROOT / "codelab/starter/challenge_solution.secpol"
def transition_count(text: str) -> int:
    return sum(len(re.findall(r"\bsettypeid\s*:", line.split("#", 1)[0])) for line in text.splitlines())
def validate_challenge(baseline_path: Path, candidate_path: Path) -> list[str]:
    failures: list[str] = []
    try:
        baseline_text = baseline_path.read_text(encoding="utf-8")
        candidate_text = candidate_path.read_text(encoding="utf-8")
        baseline = parse_secpol_file(baseline_path)
        candidate = parse_secpol_file(candidate_path)
        _, baseline_result = run_all_checks(baseline, include_paths=True)
        _, candidate_result = run_all_checks(candidate, include_paths=True)
    except Exception as exc:
        return [f"could not parse/analyze policy: {type(exc).__name__}: {exc}"]
    if not baseline_result.escalation_paths:
        failures.append("baseline does not contain the expected escalation")
    if candidate_result.escalation_paths:
        failures.append(f"candidate retains {len(candidate_result.escalation_paths)} escalation path(s)")
    before = transition_count(baseline_text)
    after = transition_count(candidate_text)
    if before != 2:
        failures.append(f"baseline changed: expected 2 settypeid transitions, got {before}")
    if after != before - 1:
        failures.append(f"minimality failed: remove exactly one transition (baseline={before}, candidate={after})")
    required = (
        "allow web_ui_t logger_helper_t : channel connect;",
        "allow_attach sensor_hal_t /dev/sensor_hal;",
        "mem_phys:0xfd000000-0xfd010000",
        "type sensor_hal_t;", "type logger_helper_t;", "type web_ui_t;",
    )
    for rule in required:
        if rule not in candidate_text:
            failures.append(f"required functionality/declaration removed: {rule}")
    return failures
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Require a zero-chain repair with exactly one transition cut.")
    parser.add_argument("candidate", nargs="?", type=Path, default=DEFAULT_CANDIDATE)
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    args = parser.parse_args(argv)
    failures = validate_challenge(args.baseline, args.candidate)
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("CHALLENGE VALIDATION: PASS")
    print("  Static escalation paths: 1 -> 0")
    print("  Exactly one settypeid edge removed")
    print("  Channel communication and sensor attach/ability preserved")
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
