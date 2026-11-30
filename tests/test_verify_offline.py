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


def test_replay_rejects_wrong_intermediate_transition(tmp_path: Path) -> None:
    logs = _copy_fixtures(tmp_path)
    path = logs / "M1_no_connect.log"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "HOP2_TRANSITION=DENIED errno=1",
            "HOP2_TRANSITION=OK target=can_hal_t",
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
