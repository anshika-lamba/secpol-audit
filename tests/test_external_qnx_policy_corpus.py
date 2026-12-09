"""Analyzer-level regression tests for pinned external QNX 8.0 policies.

These tests establish parser-to-graph behavior only. They do not claim that either
snapshot compiles with QNX secpolcompile or has been booted under enforcement.
"""

from pathlib import Path

from secpol_audit.ir import GraphEdge
from secpol_audit.parser_secpol import parse_secpol_file, parse_secpol_text
from secpol_audit.paths import analyze_paths
from secpol_audit.remediate import remediate_policy_text


FIXTURES = Path(__file__).parent / "fixtures" / "external"


def _edge_pairs(edges: list[GraphEdge]) -> set[tuple[str, str, str]]:
    return {(edge.src, edge.dst, edge.mechanism) for edge in edges}


def test_prudence_rover_qnx8_policy_parses_and_declares_expected_types() -> None:
    policy = parse_secpol_file(FIXTURES / "prudence_rover_qnx8_prudence.secpol")
    assert {"prudence_supervisor_t", "prudence_ai_t", "prudence_motor_t"} <= set(policy.types)


def test_ephemeral_v2v_qnx8_j24_policy_parses_and_declares_expected_types() -> None:
    policy = parse_secpol_file(FIXTURES / "ephemeral_v2v_qnx8_j24_policy.txt")
    assert {"j23b_gate_t", "j23b_planner_t", "j23b_test_t"} <= set(policy.types)


def test_prudence_rover_graph_keeps_ai_channel_access_review_only_and_bounded() -> None:
    policy = parse_secpol_file(FIXTURES / "prudence_rover_qnx8_prudence.secpol")
    result = analyze_paths(policy)

    review = _edge_pairs(result.review_edges)
    escalation = _edge_pairs(result.escalation_edges)

    assert ("prudence_ai_t", "prudence_verifier_t", "channel_connect") in review
    assert ("prudence_ai_t", "prudence_supervisor_t", "channel_connect") in review
    assert ("prudence_supervisor_t", "prudence_motor_t", "settypeid") in escalation
    assert not any(src == "prudence_ai_t" and dst == "prudence_motor_t" for src, dst, _ in review | escalation)


def test_ephemeral_v2v_graph_keeps_planner_connection_review_only() -> None:
    policy = parse_secpol_file(FIXTURES / "ephemeral_v2v_qnx8_j24_policy.txt")
    result = analyze_paths(policy)

    review = _edge_pairs(result.review_edges)
    escalation = _edge_pairs(result.escalation_edges)

    assert ("j23b_planner_t", "j23b_gate_t", "channel_connect") in review
    assert not any(src == "j23b_planner_t" and dst == "j23b_gate_t" for src, dst, _ in escalation)
    assert ("j23b_test_t", "j23b_gate_t", "settypeid") in escalation



def _assert_external_policy_remediation_contract(policy_path: Path) -> None:
    original_text = policy_path.read_text(encoding="utf-8")
    original_policy = parse_secpol_file(policy_path)
    original_paths = analyze_paths(original_policy)
    original_review = _edge_pairs(original_paths.review_edges)

    remediation = remediate_policy_text(original_text, str(policy_path))

    fixed_policy = parse_secpol_text(remediation.fixed_text, str(policy_path))
    fixed_paths = analyze_paths(fixed_policy)

    assert remediation.after_chains == 0
    assert not fixed_paths.escalation_paths
    assert _edge_pairs(fixed_paths.review_edges) == original_review


def test_prudence_rover_remediation_removes_escalation_without_losing_review_edges() -> None:
    _assert_external_policy_remediation_contract(
        FIXTURES / "prudence_rover_qnx8_prudence.secpol"
    )


def test_ephemeral_v2v_remediation_preserves_review_edges_and_has_no_residual_chains() -> None:
    _assert_external_policy_remediation_contract(
        FIXTURES / "ephemeral_v2v_qnx8_j24_policy.txt"
    )


def test_j24_nonroot_spawn_credential_ranges_are_not_root_privilege_sinks():
    from secpol_audit.paths import is_privileged_ability

    ir = parse_secpol_file(FIXTURES / "ephemeral_v2v_qnx8_j24_policy.txt")
    specs = [
        spec
        for rule in ir.ability_rules
        for spec in rule.abilities
        if spec.name in {"spawn_setuid", "spawn_setgid"}
    ]
    assert specs
    assert all(spec.args == ("1310-1316",) for spec in specs)
    assert all(is_privileged_ability(spec)[0] is False for spec in specs)
