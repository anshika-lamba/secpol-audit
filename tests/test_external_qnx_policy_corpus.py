"""Analyzer-level regression tests for pinned external QNX 8.0 policies.

These tests establish parser-to-graph behavior only. They do not claim that either
snapshot compiles with QNX secpolcompile or has been booted under enforcement.
"""

from pathlib import Path

from secpol_audit.ir import GraphEdge
from secpol_audit.parser_secpol import parse_secpol_file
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

    fixed_policy = parse_secpol_file(
        _write_candidate_for_parser_only(remediation.fixed_text, policy_path.name)
    )
    fixed_paths = analyze_paths(fixed_policy)

    assert remediation.after_chains == 0
    assert not fixed_paths.escalation_paths
    assert _edge_pairs(fixed_paths.review_edges) == original_review


def _write_candidate_for_parser_only(text: str, name: str) -> Path:
    # Keep the candidate in the fixture directory only for the duration of parsing.
    # The caller removes it immediately; no generated policy is committed.
    import tempfile

    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", suffix=f"_{name}", dir=FIXTURES, delete=False
    ) as candidate:
        candidate.write(text)
        return Path(candidate.name)


def test_prudence_rover_remediation_removes_escalation_without_losing_review_edges() -> None:
    _assert_external_policy_remediation_contract(
        FIXTURES / "prudence_rover_qnx8_prudence.secpol"
    )


def test_ephemeral_v2v_remediation_preserves_review_edges_and_has_no_residual_chains() -> None:
    _assert_external_policy_remediation_contract(
        FIXTURES / "ephemeral_v2v_qnx8_j24_policy.txt"
    )
