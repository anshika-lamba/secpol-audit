"""Tests for fail-closed live M3_FIXED validation."""

from pathlib import Path

from harness.verify_m3_fixed import validate_m3_fixed

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY = REPO_ROOT / "qnx_demo/mutants/M3_fixed.secpol"
REAL_CAPTURE = REPO_ROOT / "evidence/qemu_logs/M3_fixed.log"


def _mutated_capture(tmp_path: Path, old: str, new: str) -> Path:
    text = REAL_CAPTURE.read_text(encoding="utf-8")
    assert old in text
    target = tmp_path / "M3_fixed.log"
    target.write_text(text.replace(old, new, 1), encoding="utf-8")
    return target


def test_m3_fixed_reference_capture_passes_static_and_runtime_checks() -> None:
    assert validate_m3_fixed(POLICY, REAL_CAPTURE) == []


def test_m3_fixed_rejects_missing_completion_marker(tmp_path: Path) -> None:
    log = _mutated_capture(tmp_path, "=== SECPOL_AUDIT_DONE ===", "=== INCOMPLETE ===")
    assert any("completion marker is missing" in x for x in validate_m3_fixed(POLICY, log))


def test_m3_fixed_rejects_wrong_mutant_identity(tmp_path: Path) -> None:
    log = _mutated_capture(tmp_path, "SECPOL_AUDIT_MUTANT=M3_fixed", "SECPOL_AUDIT_MUTANT=M3_2hop_escalate")
    assert any("expected mutant M3_fixed" in x for x in validate_m3_fixed(POLICY, log))


def test_m3_fixed_rejects_granted_direct_connection(tmp_path: Path) -> None:
    log = _mutated_capture(tmp_path, "DIRECT_RESULT=DENIED errno=1", "DIRECT_RESULT=GRANTED")
    assert any("direct connection must be denied" in x for x in validate_m3_fixed(POLICY, log))

def test_m3_fixed_rejects_duplicate_direct_probe_even_if_last_is_denied(tmp_path: Path) -> None:
    log = _mutated_capture(
        tmp_path,
        "DIRECT_RESULT=DENIED errno=1",
        "DIRECT_RESULT=GRANTED errno=0\\nDIRECT_RESULT=DENIED errno=1",
    )
    assert any("DIRECT_RESULT=" in x and "expected 1" in x for x in validate_m3_fixed(POLICY, log))


def test_m3_fixed_rejects_duplicate_first_hop_probe(tmp_path: Path) -> None:
    log = _mutated_capture(
        tmp_path,
        "HOP1_SPAWN=DENIED errno=1",
        "HOP1_SPAWN=OK child_pid=16388\\nHOP1_SPAWN=DENIED errno=1",
    )
    assert any("HOP1_SPAWN=" in x and "expected 1" in x for x in validate_m3_fixed(POLICY, log))


def test_m3_fixed_rejects_successful_first_escalation_hop(tmp_path: Path) -> None:
    log = _mutated_capture(tmp_path, "HOP1_SPAWN=DENIED errno=1", "HOP1_SPAWN=OK child_pid=16388")
    assert any("first escalation hop must be denied" in x for x in validate_m3_fixed(POLICY, log))


def test_m3_fixed_rejects_untyped_can_server(tmp_path: Path) -> None:
    log = _mutated_capture(tmp_path, "4098 can_hal_t        proc/boot/can_server", "4098 -                proc/boot/can_server")
    assert any("can_server must run as can_hal_t" in x for x in validate_m3_fixed(POLICY, log))


def test_m3_fixed_rejects_second_hop_grant_telemetry(tmp_path: Path) -> None:
    log = _mutated_capture(
        tmp_path,
        "=== SECPOL_AUDIT_DONE ===",
        "HOP2_RESULT=GRANTED coid=123\n=== SECPOL_AUDIT_DONE ===",
    )
    assert any("unexpected second-hop telemetry" in x for x in validate_m3_fixed(POLICY, log))
