from __future__ import annotations

from harness.observe import observe_serial_text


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


def test_observer_parses_hop2_spawn_error_without_policy_denial() -> None:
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
