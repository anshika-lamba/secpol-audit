"""Regression tests for QNX spawn setup-error telemetry parsing."""

from __future__ import annotations

from harness.observe import main, observe_serial_text


def test_observer_parses_hop1_setup_error_without_policy_denial() -> None:
    obs = observe_serial_text(
        "HOP1_SETUP_ERROR=ERROR errno=12 source=posix_spawnattr_init\n"
        "=== SECPOL_AUDIT_DONE ===\n"
    )

    assert obs.hop1_setup_error_errno == 12
    assert obs.hop1_setup_error_source == "posix_spawnattr_init"
    assert obs.hop1_spawn is None
    assert obs.hop1_errno is None
    assert obs.completed is True
    assert obs.to_dict()["hop1_setup_error_source"] == "posix_spawnattr_init"


def test_observer_parses_hop2_setup_error_without_policy_denial() -> None:
    obs = observe_serial_text(
        "HOP2_SETUP_ERROR=ERROR errno=11 source=posix_spawn\n"
        "=== SECPOL_AUDIT_DONE ===\n"
    )

    assert obs.hop2_setup_error_errno == 11
    assert obs.hop2_setup_error_source == "posix_spawn"
    assert obs.hop2_spawn is None
    assert obs.hop2_spawn_errno is None
    assert obs.completed is True
    assert obs.to_dict()["hop2_setup_error_errno"] == 11


def test_observer_human_output_reports_both_setup_errors(tmp_path, capsys) -> None:
    log = tmp_path / "setup-errors.log"
    log.write_text(
        "HOP1_SETUP_ERROR=ERROR errno=12 source=posix_spawnattr_init\n"
        "HOP2_SETUP_ERROR=ERROR errno=11 source=posix_spawn\n",
        encoding="utf-8",
    )

    assert main([str(log)]) == 0
    output = capsys.readouterr().out
    assert "Hop 1 setup error: ERROR (source=posix_spawnattr_init, errno=12)" in output
    assert "Hop 2 setup error: ERROR (source=posix_spawn, errno=11)" in output
