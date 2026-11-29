"""Deterministic Replay & Cross-Target Comparison (Part J)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

CLASS_BIT_IDENTICAL = "BIT_IDENTICAL"
CLASS_SEMANTICALLY_IDENTICAL = "SEMANTICALLY_IDENTICAL"
CLASS_SAME_SECURITY_DECISION = "SAME_SECURITY_DECISION"
CLASS_DIFFERENT = "DIFFERENT"
CLASS_INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True)
class ReplayCapture:
    scenario_id: str
    target_profile: str
    input_hash: str
    raw_output: str
    security_decisions: dict[str, str]  # edge_key -> ALLOW/DENY/INCONCLUSIVE
    event_sequence: tuple[str, ...] = ()
    monotonic_offset_ns: int = 0
    clock_uncertainty_ns: int = 0

    @property
    def raw_output_sha256(self) -> str:
        return hashlib.sha256(self.raw_output.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "target_profile": self.target_profile,
            "input_hash": self.input_hash,
            "raw_output_sha256": self.raw_output_sha256,
            "security_decisions": dict(sorted(self.security_decisions.items())),
            "event_sequence_len": len(self.event_sequence),
            "monotonic_offset_ns": self.monotonic_offset_ns,
            "clock_uncertainty_ns": self.clock_uncertainty_ns,
        }


@dataclass(frozen=True)
class ReplayComparison:
    scenario_id: str
    baseline_target: str
    candidate_target: str
    classification: str
    regression_detected: bool
    decision_diffs: dict[str, tuple[str | None, str | None]] = field(default_factory=dict)
    clock_delta_ns: int = 0
    combined_uncertainty_ns: int = 0
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "baseline_target": self.baseline_target,
            "candidate_target": self.candidate_target,
            "classification": self.classification,
            "regression_detected": self.regression_detected,
            "decision_diffs": {k: list(v) for k, v in sorted(self.decision_diffs.items())},
            "clock_delta_ns": self.clock_delta_ns,
            "combined_uncertainty_ns": self.combined_uncertainty_ns,
            "notes": self.notes,
        }


def compare_replays(baseline: ReplayCapture, candidate: ReplayCapture) -> ReplayComparison:
    """Compare two deterministic scenario captures across host/QEMU/hardware targets."""
    clock_delta = candidate.monotonic_offset_ns - baseline.monotonic_offset_ns
    combined_unc = abs(baseline.clock_uncertainty_ns) + abs(candidate.clock_uncertainty_ns)

    if baseline.scenario_id != candidate.scenario_id or baseline.input_hash != candidate.input_hash:
        return ReplayComparison(
            scenario_id=baseline.scenario_id,
            baseline_target=baseline.target_profile,
            candidate_target=candidate.target_profile,
            classification=CLASS_INCONCLUSIVE,
            regression_detected=False,
            clock_delta_ns=clock_delta,
            combined_uncertainty_ns=combined_unc,
            notes="Scenario ID or input hash mismatch; captures are not directly comparable.",
        )

    all_keys = sorted(set(baseline.security_decisions) | set(candidate.security_decisions))
    diffs: dict[str, tuple[str | None, str | None]] = {}
    for k in all_keys:
        bval = baseline.security_decisions.get(k)
        cval = candidate.security_decisions.get(k)
        if bval != cval:
            diffs[k] = (bval, cval)

    if baseline.raw_output_sha256 == candidate.raw_output_sha256 and not diffs:
        return ReplayComparison(
            scenario_id=baseline.scenario_id,
            baseline_target=baseline.target_profile,
            candidate_target=candidate.target_profile,
            classification=CLASS_BIT_IDENTICAL,
            regression_detected=False,
            clock_delta_ns=clock_delta,
            combined_uncertainty_ns=combined_unc,
            notes="Bit-identical raw output and identical security decisions.",
        )

    if not diffs and baseline.event_sequence == candidate.event_sequence:
        return ReplayComparison(
            scenario_id=baseline.scenario_id,
            baseline_target=baseline.target_profile,
            candidate_target=candidate.target_profile,
            classification=CLASS_SEMANTICALLY_IDENTICAL,
            regression_detected=False,
            clock_delta_ns=clock_delta,
            combined_uncertainty_ns=combined_unc,
            notes="Identical event sequence and security decisions; raw formatting/timestamps differ.",
        )

    if not diffs:
        return ReplayComparison(
            scenario_id=baseline.scenario_id,
            baseline_target=baseline.target_profile,
            candidate_target=candidate.target_profile,
            classification=CLASS_SAME_SECURITY_DECISION,
            regression_detected=False,
            clock_delta_ns=clock_delta,
            combined_uncertainty_ns=combined_unc,
            notes="Identical security decisions across targets; auxiliary event ordering differs.",
        )

    has_inconclusive = any(
        v in ("INCONCLUSIVE", None) for pair in diffs.values() for v in pair
    )
    return ReplayComparison(
        scenario_id=baseline.scenario_id,
        baseline_target=baseline.target_profile,
        candidate_target=candidate.target_profile,
        classification=CLASS_INCONCLUSIVE if has_inconclusive else CLASS_DIFFERENT,
        regression_detected=not has_inconclusive,
        decision_diffs=diffs,
        clock_delta_ns=clock_delta,
        combined_uncertainty_ns=combined_unc,
        notes=f"{len(diffs)} security decision difference(s) detected.",
    )


__all__ = [
    "CLASS_BIT_IDENTICAL",
    "CLASS_SEMANTICALLY_IDENTICAL",
    "CLASS_SAME_SECURITY_DECISION",
    "CLASS_DIFFERENT",
    "CLASS_INCONCLUSIVE",
    "ReplayCapture",
    "ReplayComparison",
    "compare_replays",
]
