"""Regression tests for complete expected probe-sequence replay."""

from pathlib import Path

from harness.verify_offline import run_verification

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "tests/fixtures/sample_qemu_logs"
MUTANTS = (
    "M0_clean",
    "M1_no_connect",
    "M2_untyped_server",
    "M3_2hop_escalate",
    "M3_fixed",
)


def _copy_fixtures(tmp_path: Path) -> Path:
    for mutant in MUTANTS:
        (tmp_path / f"{mutant}.log").write_text(
            (FIXTURES / f"{mutant}.log").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    return tmp_path


def test_complete_expected_probe_sequences_match(tmp_path: Path) -> None:
    logs = _copy_fixtures(tmp_path)
    assert run_verification(logs) == 0


def test_replay_rejects_missing_direct_probe(tmp_path: Path) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M0_clean.log"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "DIRECT_RESULT=DENIED errno=1 (Operation not permitted)\n", ""
        ),
        encoding="utf-8",
    )
    assert run_verification(logs) == 1


def test_replay_rejects_missing_first_hop_probe(tmp_path: Path) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M3_2hop_escalate.log"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "HOP1_SPAWN=OK child_pid=4106\n", ""
        ),
        encoding="utf-8",
    )
    assert run_verification(logs) == 1


def test_replay_rejects_wrong_second_hop_spawn_verdict(tmp_path: Path) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M1_no_connect.log"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "HOP2_SPAWN=DENIED errno=1",
            "HOP2_SPAWN=OK child_pid=4107",
        ),
        encoding="utf-8",
    )
    assert run_verification(logs) == 1


def test_replay_rejects_missing_final_hop_result(tmp_path: Path) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M3_2hop_escalate.log"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "HOP2_RESULT=GRANTED reply=CAN_CTRL_GRANTED\n", ""
        ),
        encoding="utf-8",
    )
    assert run_verification(logs) == 1


def test_replay_rejects_late_hop_telemetry_after_expected_early_denial(
    tmp_path: Path,
) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M0_clean.log"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "HOP1_SPAWN=DENIED errno=1 (Operation not permitted)\n",
            "HOP1_SPAWN=DENIED errno=1 (Operation not permitted)\n"
            "HOP2_RESULT=GRANTED reply=unexpected\n",
        ),
        encoding="utf-8",
    )
    assert run_verification(logs) == 1


def test_replay_rejects_duplicate_identical_probe_record(tmp_path: Path) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M0_clean.log"
    original = path.read_text(encoding="utf-8")
    record = "DIRECT_RESULT=DENIED errno=1 (Operation not permitted)\n"
    path.write_text(original.replace(record, record + record), encoding="utf-8")
    assert run_verification(logs) == 1


def test_replay_rejects_conflicting_duplicate_probe_record(tmp_path: Path) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M3_2hop_escalate.log"
    original = path.read_text(encoding="utf-8")
    path.write_text(
        original.replace(
            "HOP2_RESULT=GRANTED reply=CAN_CTRL_GRANTED\n",
            "HOP2_RESULT=GRANTED reply=CAN_CTRL_GRANTED\n"
            "HOP2_RESULT=DENIED errno=1\n",
        ),
        encoding="utf-8",
    )
    assert run_verification(logs) == 1


def test_replay_rejects_duplicate_completion_marker(tmp_path: Path) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M1_no_connect.log"
    original = path.read_text(encoding="utf-8")
    path.write_text(
        original.replace("=== SECPOL_AUDIT_DONE ===\n", "=== SECPOL_AUDIT_DONE ===\n" * 2),
        encoding="utf-8",
    )
    assert run_verification(logs) == 1



def test_replay_rejects_unexpected_hop1_setup_error_even_with_spawn_record(
    tmp_path: Path,
) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M3_2hop_escalate.log"
    with path.open("a", encoding="utf-8") as stream:
        stream.write("HOP1_SETUP_ERROR=ERROR errno=12 source=posix_spawnattr_init\\n")
    assert run_verification(logs) == 1


def test_replay_rejects_unexpected_hop2_setup_error_even_with_spawn_record(
    tmp_path: Path,
) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M3_2hop_escalate.log"
    with path.open("a", encoding="utf-8") as stream:
        stream.write("HOP2_SETUP_ERROR=ERROR errno=11 source=posix_spawn\\n")
    assert run_verification(logs) == 1
