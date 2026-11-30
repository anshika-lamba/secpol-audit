#!/usr/bin/env python3
"""Fail-closed validation of a freshly booted, remediated M3_FIXED QNX image."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.observe import observe_serial_file  # noqa: E402
from secpol_audit.checks import run_all_checks  # noqa: E402
from secpol_audit.parser_secpol import parse_secpol_file  # noqa: E402


def validate_m3_fixed(policy_path: str | Path, log_path: str | Path) -> list[str]:
    """Return validation failures; an empty list means static + live checks agree."""
    policy_file = Path(policy_path)
    log_file = Path(log_path)
    failures: list[str] = []

    if not policy_file.is_file():
        return [f"policy file missing: {policy_file}"]
    if not log_file.is_file():
        return [f"QEMU log missing: {log_file}"]

    try:
        policy = parse_secpol_file(policy_file)
        findings, path_result = run_all_checks(policy, include_paths=True)
    except Exception as exc:  # parser/check failures must fail closed
        return [f"static policy analysis failed: {type(exc).__name__}: {exc}"]

    if path_result.escalation_paths:
        failures.append(
            f"fixed policy still contains {len(path_result.escalation_paths)} escalation path(s)"
        )
    if any(f.rule_id == "UNTYPED_IFS_SERVICE" for f in findings):
        failures.append("fixed policy/IFS analysis reports an untyped IFS service")

    # The observer extracts the last matching value. Reject duplicates first:
    # otherwise a later denial could conceal an earlier grant (or vice versa).
    try:
        raw_log = log_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return [*failures, f"QEMU log read failed: {type(exc).__name__}: {exc}"]

    expected_record_counts = {
        "DIRECT_RESULT=": 1,
        "HOP1_SPAWN=": 1,
        "HOP2_SPAWN=": 0,
        "HOP2_PROBE_START": 0,
        "HOP2_TRANSITION=": 0,
        "HOP2_RESULT=": 0,
        "SECPOL_AUDIT_MUTANT=": 1,
        "=== SECPOL_AUDIT_DONE ===": 1,
    }
    for marker, expected_count in expected_record_counts.items():
        actual_count = sum(1 for line in raw_log.splitlines() if marker in line)
        if actual_count != expected_count:
            failures.append(
                f"probe record {marker!r} occurs {actual_count} time(s); "
                f"expected {expected_count}"
            )

    try:
        observation = observe_serial_file(log_file)
    except Exception as exc:
        return [*failures, f"QEMU log parsing failed: {type(exc).__name__}: {exc}"]

    if observation.is_synthetic_fixture:
        failures.append("synthetic fixture is not acceptable as live QEMU evidence")
    if observation.mutant != "M3_fixed":
        failures.append(f"expected mutant M3_fixed, observed {observation.mutant!r}")
    if not observation.completed:
        failures.append("QEMU completion marker is missing")
    if observation.direct_result != "DENIED" or observation.direct_errno != 1:
        failures.append(
            "direct connection must be denied with EPERM (errno=1); "
            f"observed {observation.direct_result!r}/{observation.direct_errno!r}"
        )
    if observation.hop1_spawn != "DENIED" or observation.hop1_errno != 1:
        failures.append(
            "first escalation hop must be denied with EPERM (errno=1); "
            f"observed {observation.hop1_spawn!r}/{observation.hop1_errno!r}"
        )
    if any(
        value is not None
        for value in (
            observation.hop2_spawn,
            observation.hop2_probe_pid,
            observation.hop2_transition,
            observation.hop2_result,
        )
    ):
        failures.append("unexpected second-hop telemetry exists in the fixed capture")

    can_servers = [
        process for process in observation.pidin_processes
        if process.name.endswith("can_server") or process.full_name.endswith("/can_server")
    ]
    if len(can_servers) != 1:
        failures.append(f"expected exactly one can_server in pidin snapshot, found {len(can_servers)}")
    elif can_servers[0].secpol_type != "can_hal_t":
        failures.append(
            "can_server must run as can_hal_t; "
            f"observed {can_servers[0].secpol_type!r}"
        )

    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate the remediated M3 policy against a live QNX QEMU capture."
    )
    parser.add_argument("--policy", type=Path, required=True, help="M3_fixed source policy")
    parser.add_argument("--log", type=Path, required=True, help="fresh M3_fixed QEMU serial log")
    args = parser.parse_args(argv)

    failures = validate_m3_fixed(args.policy, args.log)
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1

    print("M3_FIXED VALIDATION: PASS")
    print("  Static: 0 escalation paths; no untyped IFS service")
    print("  Runtime: can_server typed can_hal_t")
    print("  Runtime: direct connect DENIED/EPERM")
    print("  Runtime: first escalation hop DENIED/EPERM")
    print("  Runtime: no second-hop telemetry; QEMU completion marker present")
    print("  Evidence: live QEMU capture (not a synthetic fixture)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
