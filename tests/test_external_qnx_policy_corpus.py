"""Parser smoke tests for pinned, externally authored QNX 8.0 policy snapshots."""

from pathlib import Path

from secpol_audit.parser_secpol import parse_secpol_file


FIXTURES = Path(__file__).parent / "fixtures" / "external"


def test_prudence_rover_qnx8_policy_parses_and_declares_expected_types() -> None:
    policy = parse_secpol_file(FIXTURES / "prudence_rover_qnx8_prudence.secpol")
    assert {"prudence_supervisor_t", "prudence_ai_t", "prudence_motor_t"} <= set(policy.types)


def test_ephemeral_v2v_qnx8_j24_policy_parses_and_declares_expected_types() -> None:
    policy = parse_secpol_file(FIXTURES / "ephemeral_v2v_qnx8_j24_policy.txt")
    assert {"j23b_gate_t", "j23b_planner_t", "j23b_test_t"} <= set(policy.types)
