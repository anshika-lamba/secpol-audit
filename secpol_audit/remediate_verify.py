"""Fail-closed remediation verification and machine-readable evidence receipts."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from secpol_audit.ir import IfsIR, ParseDiagnostic, PolicyIR, SourceSpan
from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.paths import analyze_paths
from secpol_audit.remediate import (
    COST_MODEL_ID,
    RemediationResult,
    remediate_policy_text,
)

RECEIPT_SCHEMA_VERSION = "1.0"

STATIC_ANALYSIS_PASS = "STATIC_ANALYSIS_PASS"
REMEDIATION_PASS = "REMEDIATION_PASS"
POLICY_COMPILE_PASS = "POLICY_COMPILE_PASS"
RUNTIME_ATTACK_BLOCKED = "RUNTIME_ATTACK_BLOCKED"
POSITIVE_CONTROLS_PASS = "POSITIVE_CONTROLS_PASS"
EVIDENCE_COMPLETE = "EVIDENCE_COMPLETE"
VERIFICATION_FAILED = "VERIFICATION_FAILED"
VERIFICATION_INCOMPLETE = "VERIFICATION_INCOMPLETE"

VALID_FINAL_STATUSES = frozenset({
    EVIDENCE_COMPLETE,
    VERIFICATION_FAILED,
    VERIFICATION_INCOMPLETE,
})

REQUIRED_RECEIPT_FIELDS = (
    "schema_version",
    "run_id",
    "source_policy_sha256",
    "generated_policy_sha256",
    "policy_identity",
    "source_commit",
    "remediation_algorithm",
    "remediation_version",
    "attacker_origins",
    "protected_sinks",
    "original_attack_paths",
    "selected_cut_edges",
    "edge_costs",
    "cost_model_id",
    "preserved_edges",
    "remaining_prohibited_paths",
    "static_validation_outcome",
    "compiler_outcome",
    "qemu_boot_outcome",
    "expected_probe_schedule",
    "actual_probe_results",
    "pid_correlation_results",
    "native_telemetry_refs",
    "dropped_events",
    "evidence_hashes",
    "verification_stages",
    "final_status",
    "limitations",
    "disclaimer",
)


def _git_head_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], stderr=subprocess.DEVNULL, text=True
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def validate_remediation_receipt(receipt: dict[str, Any]) -> None:
    """Strictly validate a remediation evidence receipt; raise ValueError on any defect."""
    if not isinstance(receipt, dict):
        raise ValueError("Receipt must be a JSON object")
    for field in REQUIRED_RECEIPT_FIELDS:
        if field not in receipt:
            raise ValueError(f"Receipt missing required field '{field}'")
    if receipt["schema_version"] != RECEIPT_SCHEMA_VERSION:
        raise ValueError(f"Unsupported receipt schema_version: {receipt['schema_version']!r}")
    if receipt["final_status"] not in VALID_FINAL_STATUSES:
        raise ValueError(f"Invalid final_status: {receipt['final_status']!r}")
    for hfield in ("source_policy_sha256", "generated_policy_sha256"):
        hval = receipt[hfield]
        if not isinstance(hval, str) or len(hval) != 64:
            raise ValueError(f"Invalid SHA-256 hex in '{hfield}'")
    if not isinstance(receipt["dropped_events"], int) or receipt["dropped_events"] < 0:
        raise ValueError("dropped_events must be a non-negative integer")
    if receipt["final_status"] == EVIDENCE_COMPLETE:
        if receipt["remaining_prohibited_paths"]:
            raise ValueError("Inconsistent receipt: EVIDENCE_COMPLETE with remaining_prohibited_paths")
        if receipt["dropped_events"] != 0:
            raise ValueError("Inconsistent receipt: EVIDENCE_COMPLETE with dropped_events != 0")
        if receipt["compiler_outcome"] != "PASS" or receipt["qemu_boot_outcome"] != "PASS":
            raise ValueError("Inconsistent receipt: EVIDENCE_COMPLETE requires compiler and QEMU PASS")


def verify_and_generate_remediation(
    source_policy_path: Path,
    output_policy_path: Path,
    *,
    ifs: IfsIR | None = None,
    protected_edges: set[tuple[str, str]] | None = None,
    edge_costs: dict[tuple[str, str], int] | None = None,
    run_id: str = "local-run",
    compiler_outcome: str = "NOT_RUN",
    qemu_boot_outcome: str = "NOT_RUN",
    completeness: dict[str, Any] | None = None,
    native_telemetry_refs: list[str] | None = None,
) -> tuple[RemediationResult, dict[str, Any]]:
    """Run remediation, re-parse & verify the generated artifact, and build a fail-closed receipt."""
    if source_policy_path.resolve() == output_policy_path.resolve():
        raise ValueError("Refusing to overwrite source policy file; output_policy_path must differ")

    source_bytes = source_policy_path.read_bytes()
    source_sha = hashlib.sha256(source_bytes).hexdigest()
    source_text = source_bytes.decode("utf-8")
    policy = parse_secpol_file(source_policy_path)
    before_paths = analyze_paths(policy, ifs=ifs)

    rem = remediate_policy_text(
        source_text,
        str(source_policy_path),
        ifs=ifs,
        protected_edges=protected_edges,
        edge_costs=edge_costs,
    )

    output_policy_path.parent.mkdir(parents=True, exist_ok=True)
    output_policy_path.write_text(rem.fixed_text, encoding="utf-8")
    gen_sha = hashlib.sha256(rem.fixed_text.encode("utf-8")).hexdigest()

    # Independently re-parse generated policy and recalculate reachability
    reparsed = parse_secpol_file(output_policy_path)
    after_paths = analyze_paths(reparsed, ifs=ifs)

    remaining_paths = [
        {"nodes": list(p.nodes), "edges": [f"{e.src}->{e.dst}({e.mechanism})" for e in p.edges]}
        for p in after_paths.escalation_paths
    ]
    if remaining_paths:
        raise ParseDiagnostic(
            "REMEDIATION_ERROR",
            f"Generated policy still contains {len(remaining_paths)} prohibited escalation path(s)",
            SourceSpan(file=str(output_policy_path), line=1, col=1),
        )

    prot = protected_edges or set()
    surviving_edges = {(e.src, e.dst) for e in after_paths.escalation_edges} | {
        (e.src, e.dst) for e in after_paths.review_edges
    }
    missing_prot = sorted(prot - surviving_edges)
    if missing_prot:
        raise ParseDiagnostic(
            "REMEDIATION_ERROR",
            f"Protected edge(s) lost during remediation: {missing_prot}",
            SourceSpan(file=str(output_policy_path), line=1, col=1),
        )

    stages: list[str] = [STATIC_ANALYSIS_PASS, REMEDIATION_PASS]
    dropped = int(completeness.get("dropped_events", 0)) if completeness else 0
    mismatches = int(completeness.get("mismatches", 0)) if completeness else 0
    comp_result = completeness.get("result") if completeness else None

    if compiler_outcome == "PASS":
        stages.append(POLICY_COMPILE_PASS)
    if comp_result == "COMPLETE" and mismatches == 0 and dropped == 0:
        stages.extend([RUNTIME_ATTACK_BLOCKED, POSITIVE_CONTROLS_PASS, EVIDENCE_COMPLETE])
        final_status = EVIDENCE_COMPLETE
    elif compiler_outcome == "FAIL" or qemu_boot_outcome == "FAIL" or mismatches > 0 or comp_result == "MISMATCH":
        final_status = VERIFICATION_FAILED
    else:
        final_status = VERIFICATION_INCOMPLETE

    receipt: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "run_id": run_id,
        "source_policy_sha256": source_sha,
        "generated_policy_sha256": gen_sha,
        "policy_identity": policy.source_path,
        "source_commit": _git_head_commit(),
        "remediation_algorithm": "edmonds-karp-iterative-min-cut",
        "remediation_version": "1.0",
        "attacker_origins": sorted({p.nodes[0] for p in before_paths.escalation_paths if p.nodes}),
        "protected_sinks": sorted({p.nodes[-1] for p in before_paths.escalation_paths if p.nodes}),
        "original_attack_paths": [
            {"nodes": list(p.nodes), "edges": [f"{e.src}->{e.dst}({e.mechanism})" for e in p.edges]}
            for p in before_paths.escalation_paths
        ],
        "selected_cut_edges": [
            {"source": c.source, "target": c.target, "weight": c.weight, "kinds": list(c.kinds)}
            for c in rem.cut_edges
        ],
        "edge_costs": {f"{c.source}->{c.target}": c.weight for c in rem.cut_edges},
        "cost_model_id": COST_MODEL_ID,
        "preserved_edges": [f"{u}->{v}" for u, v in sorted(prot)],
        "remaining_prohibited_paths": remaining_paths,
        "static_validation_outcome": "PASS",
        "compiler_outcome": compiler_outcome,
        "qemu_boot_outcome": qemu_boot_outcome,
        "expected_probe_schedule": completeness.get("probes_total") if completeness else None,
        "actual_probe_results": completeness.get("probes_completed") if completeness else None,
        "pid_correlation_results": completeness.get("kernel_events_correlated") if completeness else None,
        "native_telemetry_refs": native_telemetry_refs or [],
        "dropped_events": dropped,
        "evidence_hashes": {"source_policy": source_sha, "generated_policy": gen_sha},
        "verification_stages": stages,
        "final_status": final_status,
        "limitations": [
            "Static preservation of protected edges does not prove full application-level functional equivalence.",
            "Live QNX compilation and QEMU boot require QNX SDP 8.0.",
        ],
        "disclaimer": (
            "Auditable evidence package for policy remediation and verification; "
            "not a cryptographic proof of complete system security."
        ),
    }
    validate_remediation_receipt(receipt)
    return rem, receipt
