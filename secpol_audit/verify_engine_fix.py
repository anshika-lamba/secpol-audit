#!/usr/bin/env python3
"""Fail-closed validation that the *remediation engine's own output* was booted on QNX.

Three independent claims are checked; any failure exits non-zero:

1. PROVENANCE  The policy that was compiled into the image is byte-identical to a fresh
               ``secpol-audit fix`` of the vulnerable source policy.
2. STATIC      The remediated policy has zero escalation paths.
3. LIVE        A real (non-synthetic) QEMU serial log shows: the direct connection denied,
               hop 1 still permitted (the engine keeps that transition), hop 2 denied with
               EPERM, no second-hop telemetry, and the hop-2 attempt came from the very
               process that hop 1 spawned (PID lineage from the target's own markers).

Until a live log exists this script cannot pass; absence of evidence is a failure, not a skip.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from secpol_audit.observe import observe_serial_file  # noqa: E402
from secpol_audit.parser_secpol import parse_secpol_text  # noqa: E402
from secpol_audit.paths import analyze_paths  # noqa: E402
from secpol_audit.remediate import remediate_policy_text  # noqa: E402

EXPECTED_MUTANT = "M3_engine_fixed"
EXPECTED_RECORD_COUNTS = {
    "DIRECT_RESULT=": 1,
    "HOP1_SPAWN=": 1,
    "HOP2_SPAWN=": 1,
    "HOP1_SETUP_ERROR=": 0,
    "HOP2_SETUP_ERROR=": 0,
    "HOP2_PROBE_START": 0,
    "HOP2_TRANSITION=": 0,
    "HOP2_RESULT=": 0,
    "SECPOL_AUDIT_MUTANT=": 1,
    "=== SECPOL_AUDIT_DONE ===": 1,
}


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_engine_fix(
    source_policy: str | Path,
    booted_policy: str | Path,
    log_path: str | Path,
    *,
    allow_synthetic: bool = False,
) -> list[str]:
    """Return failures (empty list == all three claims hold)."""
    src, booted, log = Path(source_policy), Path(booted_policy), Path(log_path)
    for label, p in (("source policy", src), ("booted policy", booted), ("QEMU log", log)):
        if not p.is_file():
            return [f"{label} missing: {p}"]
    failures: list[str] = []

    # 1. provenance
    src_text = src.read_text(encoding="utf-8")
    try:
        booted_bytes = booted.read_bytes()
        booted_text = booted_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"booted policy is not readable UTF-8: {type(exc).__name__}: {exc}"]
    try:
        engine_text = remediate_policy_text(src_text, str(src)).fixed_text
    except Exception as exc:  # noqa: BLE001 - fail closed
        return [f"remediation engine failed on source policy: {type(exc).__name__}: {exc}"]
    engine_bytes = engine_text.encode("utf-8")
    if engine_bytes != booted_bytes:
        failures.append(
            "booted policy is NOT byte-identical to the engine output "
            f"(engine sha256={hashlib.sha256(engine_bytes).hexdigest()[:16]}…, "
            f"booted sha256={hashlib.sha256(booted_bytes).hexdigest()[:16]}…)"
        )

    # 2. static
    try:
        residual = analyze_paths(parse_secpol_text(booted_text, str(booted))).escalation_paths
    except Exception as exc:  # noqa: BLE001
        return [*failures, f"static analysis of booted policy failed: {type(exc).__name__}: {exc}"]
    if residual:
        failures.append(f"booted policy still contains {len(residual)} escalation path(s)")

    # 3. live
    try:
        raw = log.read_text(encoding="utf-8")
        obs = observe_serial_file(log)
    except Exception as exc:  # noqa: BLE001
        return [*failures, f"QEMU log unreadable: {type(exc).__name__}: {exc}"]
    for marker, expected in EXPECTED_RECORD_COUNTS.items():
        actual = sum(1 for line in raw.splitlines() if marker in line)
        if actual != expected:
            failures.append(f"probe record {marker!r} occurs {actual} time(s); expected {expected}")
    if obs.is_synthetic_fixture and not allow_synthetic:
        failures.append("synthetic fixture is not acceptable as live QEMU evidence")
    if not obs.completed:
        failures.append("completion marker missing")
    if obs.mutant != EXPECTED_MUTANT:
        failures.append(f"expected mutant {EXPECTED_MUTANT!r}, observed {obs.mutant!r}")
    if obs.direct_result != "DENIED" or obs.direct_errno != 1:
        failures.append(f"direct connection must be DENIED/errno=1; observed {obs.direct_result!r}/{obs.direct_errno!r}")
    if obs.hop1_spawn != "OK" or obs.hop1_child_pid is None:
        failures.append(f"hop 1 must still be permitted (engine keeps it); observed {obs.hop1_spawn!r}")
    if obs.hop2_spawn != "DENIED" or obs.hop2_spawn_errno != 1:
        failures.append(f"hop 2 must be DENIED/errno=1; observed {obs.hop2_spawn!r}/{obs.hop2_spawn_errno!r}")
    if any(v is not None for v in (obs.hop2_probe_pid, obs.hop2_transition, obs.hop2_result)):
        failures.append("second-hop transition/probe telemetry exists although hop 2 must be blocked")

    # PID lineage: the process that attempted hop 2 is the one hop 1 created.
    m = re.search(r"DIAG_HELPER_START pid=(\d+)", raw)
    if obs.hop1_child_pid is not None:
        if not m:
            failures.append("DIAG_HELPER_START marker missing; hop-2 attempt cannot be tied to the hop-1 child")
        elif int(m.group(1)) != obs.hop1_child_pid:
            failures.append(
                f"lineage mismatch: hop-1 child pid={obs.hop1_child_pid}, DIAG_HELPER_START pid={m.group(1)}"
            )

    servers = [p for p in obs.pidin_processes if p.name.endswith("can_server") or p.full_name.endswith("/can_server")]
    if len(servers) != 1:
        failures.append(f"expected exactly one can_server in pidin snapshot, found {len(servers)}")
    elif servers[0].secpol_type != "can_hal_t":
        failures.append(f"can_server must run as can_hal_t; observed {servers[0].secpol_type!r}")
    return failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate that the remediation engine's own output was booted on QNX 8.0.")
    ap.add_argument("--source", type=Path, required=True, help="vulnerable source policy (e.g. M3_2hop_escalate.secpol)")
    ap.add_argument("--policy", type=Path, required=True, help="policy that was compiled into the booted image")
    ap.add_argument("--log", type=Path, required=True, help="QEMU serial log of the boot")
    args = ap.parse_args(argv)
    failures = validate_engine_fix(args.source, args.policy, args.log)
    if failures:
        for f in failures:
            print(f"FAIL: {f}", file=sys.stderr)
        return 1
    print("ENGINE-FIX VALIDATION: PASS")
    print("  Provenance: booted policy is byte-identical to `secpol-audit fix` output")
    print("  Static: 0 escalation paths")
    print("  Live: direct DENIED, hop1 OK, hop2 DENIED (EPERM), hop-2 attempt came from the hop-1 child")
    return 0


if __name__ == "__main__":
    sys.exit(main())
