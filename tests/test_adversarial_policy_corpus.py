"""Adversarial policy corpus: overlapping attributes, multi-sink paths, and cycles."""

from __future__ import annotations

from secpol_audit.parser_secpol import parse_secpol_text
from secpol_audit.paths import analyze_paths
from secpol_audit.remediate import remediate_policy_text


OVERLAPPING_ATTRIBUTE_POLICY = """
attribute shared_helper;
type ui_t;
type good_helper_t, shared_helper;
type bad_helper_t, shared_helper;
type safe_worker_t;
type sink_mem_t;
type sink_io_t;
type cycle_a_t;
type cycle_b_t;

allow sink_mem_t self:ability { nonroot mem_phys:0x1000-0x2000 };
allow sink_io_t self:ability { nonroot io };
allow shared_helper self:ability { nonroot settypeid:safe_worker_t };
allow safe_worker_t self:ability { nonroot };
allow ui_t self:ability { nonroot settypeid:bad_helper_t };
allow bad_helper_t self:ability { nonroot settypeid:sink_mem_t,sink_io_t };
allow ui_t sink_mem_t : channel connect;
allow cycle_a_t self:ability { nonroot settypeid:cycle_b_t };
allow cycle_b_t self:ability { nonroot settypeid:cycle_a_t };
"""


def test_overlapping_attribute_fanout_and_multi_sink_paths_are_explicit() -> None:
    result = analyze_paths(parse_secpol_text(OVERLAPPING_ATTRIBUTE_POLICY, "overlap.secpol"))

    paths = {path.nodes for path in result.escalation_paths}
    assert ("ui_t", "bad_helper_t", "sink_mem_t") in paths
    assert ("ui_t", "bad_helper_t", "sink_io_t") in paths
    assert ("good_helper_t", "safe_worker_t") not in paths
    assert ("bad_helper_t", "safe_worker_t") not in paths

    # A disconnected, unprivileged cycle must not become a privilege path.
    assert not any(path.source in {"cycle_a_t", "cycle_b_t"} for path in result.escalation_paths)


def test_remediation_cuts_the_shared_attack_entry_without_destroying_safe_edges() -> None:
    result = remediate_policy_text(OVERLAPPING_ATTRIBUTE_POLICY, "overlap.secpol")

    assert result.before_chains >= 2
    assert result.after_chains == 0
    assert len(result.cut_edges) == 1
    assert (result.cut_edges[0].source, result.cut_edges[0].target) == ("ui_t", "bad_helper_t")

    # The shared attribute permission is still needed by both concrete helpers.
    assert "settypeid:safe_worker_t" in result.fixed_text
    # REVIEW_ONLY functionality is not part of the escalation cut.
    assert "allow ui_t sink_mem_t : channel connect;" in result.fixed_text
    fixed = parse_secpol_text(result.fixed_text, "overlap.fixed.secpol")
    assert analyze_paths(fixed).escalation_paths == []
