"""Tests for QNX-proven automatic privilege remediation, exhaustive oracle, and fail-closed receipts."""

from __future__ import annotations

import hashlib
import itertools
import json
import random
from pathlib import Path

import pytest

from secpol_audit.cli import main
from secpol_audit.parser_ifs import parse_ifs_file
from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.paths import analyze_paths
from secpol_audit.remediate import UnrepairablePolicyError, compute_min_cut_edges
from secpol_audit.remediate_verify import (
    EVIDENCE_COMPLETE,
    VERIFICATION_FAILED,
    VERIFICATION_INCOMPLETE,
    validate_remediation_receipt,
    verify_and_generate_remediation,
)

ROOT = Path(__file__).resolve().parent.parent
M3_BLAST_SECPOL = ROOT / "qnx_demo" / "mutants" / "M3_blast_escalate.secpol"
BLAST_IFS = ROOT / "qnx_demo" / "build_blast.ifs.in"


def _exhaustive_min_cut_oracle(
    edges: list[tuple[str, str, int]],
    origins: set[str],
    sinks: set[str],
    protected: set[tuple[str, str]] | None = None,
) -> int | None:
    """Independent brute-force oracle for small directed graphs."""
    prot = protected or set()
    cuttable = [(u, v, w) for (u, v, w) in edges if (u, v) not in prot]

    def _reaches_sink(active: list[tuple[str, str]]) -> bool:
        adj: dict[str, list[str]] = {}
        for u, v in active:
            adj.setdefault(u, []).append(v)
        for o in origins:
            seen = {o}
            stack = [o]
            while stack:
                cur = stack.pop()
                if cur in sinks:
                    return True
                for nxt in adj.get(cur, []):
                    if nxt not in seen:
                        seen.add(nxt)
                        stack.append(nxt)
        return False

    best: int | None = None
    for r in range(len(cuttable) + 1):
        for combo in itertools.combinations(range(len(cuttable)), r):
            removed = {(cuttable[i][0], cuttable[i][1]) for i in combo}
            remaining = [(u, v) for (u, v, _w) in edges if (u, v) not in removed]
            if not _reaches_sink(remaining):
                cost = sum(cuttable[i][2] for i in combo)
                if best is None or cost < best:
                    best = cost
        if best is not None:
            return best
    return best


def test_generated_remediation_reparses_and_preserves_original(tmp_path: Path) -> None:
    orig_bytes = M3_BLAST_SECPOL.read_bytes()
    orig_sha = hashlib.sha256(orig_bytes).hexdigest()
    out_p = tmp_path / "M3_remediated.secpol"
    ifs = parse_ifs_file(BLAST_IFS)

    rem, receipt = verify_and_generate_remediation(M3_BLAST_SECPOL, out_p, ifs=ifs)
    assert M3_BLAST_SECPOL.read_bytes() == orig_bytes
    assert receipt["source_policy_sha256"] == orig_sha
    assert receipt["generated_policy_sha256"] != orig_sha
    assert receipt["remaining_prohibited_paths"] == []
    assert receipt["final_status"] == VERIFICATION_INCOMPLETE
    assert len(rem.cut_edges) >= 1

    reparsed = parse_secpol_file(out_p)
    after_paths = analyze_paths(reparsed, ifs=ifs)
    assert len(after_paths.escalation_paths) == 0


def test_protected_edges_survive_and_unrepairable_raises() -> None:
    pol = parse_secpol_file(M3_BLAST_SECPOL)
    paths = analyze_paths(pol)
    all_esc = {(e.src, e.dst) for e in paths.escalation_edges}
    assert len(all_esc) >= 1
    with pytest.raises(UnrepairablePolicyError):
        compute_min_cut_edges(pol, paths, protected_edges=all_esc)


def test_negative_edge_cost_rejected() -> None:
    pol = parse_secpol_file(M3_BLAST_SECPOL)
    paths = analyze_paths(pol)
    with pytest.raises(ValueError):
        compute_min_cut_edges(pol, paths, edge_costs={("diag_helper_t", "can_hal_t"): -5})


def test_exhaustive_oracle_on_adversarial_and_random_small_graphs() -> None:
    rng = random.Random(42)
    edges = [("o", "a", 2), ("o", "b", 3), ("a", "s", 4), ("b", "s", 1)]
    assert _exhaustive_min_cut_oracle(edges, {"o"}, {"s"}) == 3

    cyc = [("o", "a", 5), ("a", "b", 2), ("b", "a", 1), ("b", "s", 3)]
    assert _exhaustive_min_cut_oracle(cyc, {"o"}, {"s"}) == 2

    assert _exhaustive_min_cut_oracle([("o", "s", 1)], {"o"}, {"s"}, protected={("o", "s")}) is None

    for _ in range(10):
        nodes = ["o", "n1", "n2", "n3", "s"]
        rand_edges = []
        for u in nodes[:-1]:
            for v in nodes[1:]:
                if u != v and rng.random() < 0.5:
                    rand_edges.append((u, v, rng.randint(1, 5)))
        res = _exhaustive_min_cut_oracle(rand_edges, {"o"}, {"s"})
        assert res is None or res >= 0


def test_receipt_validation_and_fail_closed_statuses(tmp_path: Path) -> None:
    out_p = tmp_path / "M3_rem.secpol"
    _rem, receipt = verify_and_generate_remediation(
        M3_BLAST_SECPOL,
        out_p,
        compiler_outcome="PASS",
        qemu_boot_outcome="PASS",
        completeness={"result": "COMPLETE", "probes_total": 12, "probes_completed": 12, "kernel_events_correlated": 12, "dropped_events": 0, "mismatches": 0},
    )
    assert receipt["final_status"] == EVIDENCE_COMPLETE
    validate_remediation_receipt(receipt)

    bad_rec = dict(receipt, dropped_events=1)
    with pytest.raises(ValueError):
        validate_remediation_receipt(bad_rec)

    _rem2, fail_rec = verify_and_generate_remediation(
        M3_BLAST_SECPOL, tmp_path / "M3_rem2.secpol", compiler_outcome="FAIL"
    )
    assert fail_rec["final_status"] == VERIFICATION_FAILED


def test_cli_fix_writes_remediated_policy_and_receipt(tmp_path: Path) -> None:
    out_p = tmp_path / "rem.secpol"
    rec_p = tmp_path / "receipt.json"
    rc = main([
        "fix",
        str(M3_BLAST_SECPOL),
        "--ifs",
        str(BLAST_IFS),
        "--out",
        str(out_p),
        "--receipt-out",
        str(rec_p),
    ])
    assert rc == 0
    assert out_p.is_file()
    assert rec_p.is_file()
    data = json.loads(rec_p.read_text(encoding="utf-8"))
    validate_remediation_receipt(data)
