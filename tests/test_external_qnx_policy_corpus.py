"""Analyzer-level regression tests for pinned external QNX 8.0 policies.

These tests establish parser-to-graph behavior only. They do not claim that either
snapshot compiles with QNX secpolcompile or has been booted under enforcement.
"""

from pathlib import Path

from secpol_audit.ir import GraphEdge
from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.paths import analyze_paths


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
