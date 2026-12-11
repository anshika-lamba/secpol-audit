"""Generate reproducible host-side audit reports for pinned external QNX policies.

This report records static analyzer output and proposed remediation only. It does
not claim QNX secpolcompile success or runtime enforcement of these snapshots.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from secpol_audit.checks import run_all_checks
from secpol_audit.parser_secpol import parse_secpol_file, parse_secpol_text
from secpol_audit.paths import analyze_paths
from secpol_audit.remediate import remediate_policy_text

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "tests" / "fixtures" / "external"
POLICIES = (
    {
        "id": "prudence-rover",
        "path": CORPUS / "prudence_rover_qnx8_prudence.secpol",
        "upstream": "https://github.com/AtlasRoX/Prudence-Rover/blob/af9c41d997f90582cb1c69f77350d0fc198fa998/qnx/image/prudence.secpol",
        "classification": "public hackathon-project policy; not a production deployment",
    },
    {
        "id": "ephemeral-v2v-j24",
        "path": CORPUS / "ephemeral_v2v_qnx8_j24_policy.txt",
        "upstream": "https://github.com/jiarong0423/ephemeral-v2v-qnx/blob/1929e065e8d338a91f3f38650d980110951fe181/boot/qnx_target/secpol/j24_policy.txt",
        "classification": "public draft/candidate policy; not certified",
    },
)


def _edge_dicts(edges: list[Any]) -> list[dict[str, Any]]:
    return [edge.to_dict() for edge in edges]


def build_policy_report(spec: dict[str, Any], output_dir: Path | None = None) -> dict[str, Any]:
    """Run checks, graph analysis, and static remediation for one pinned snapshot."""
    path: Path = spec["path"]
    original_text = path.read_text(encoding="utf-8")
    source_sha256 = hashlib.sha256(original_text.encode("utf-8")).hexdigest()
    policy = parse_secpol_file(path)
    findings, checked_paths = run_all_checks(policy, include_paths=True)
    remediation = remediate_policy_text(original_text, str(path))
    fixed_sha256 = hashlib.sha256(remediation.fixed_text.encode("utf-8")).hexdigest()
    fixed_policy = parse_secpol_text(remediation.fixed_text, str(path))
    fixed_findings, fixed_checked_paths = run_all_checks(fixed_policy, include_paths=True)
    before_graph = analyze_paths(policy)
    after_graph = analyze_paths(fixed_policy)

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        output_name = f"{spec['id']}.remediated.secpol"
        (output_dir / output_name).write_text(
            remediation.fixed_text, encoding="utf-8"
        )

    return {
        "id": spec["id"],
        "source": {
            "snapshot": path.relative_to(ROOT).as_posix(),
            "upstream_immutable_url": spec["upstream"],
            "classification": spec["classification"],
            "sha256": source_sha256,
        },
        "scope": "host-side static analysis; no QNX compiler or runtime claim",
        "before": {
            "type_count": len(policy.types),
            "finding_count": len(findings),
            "findings": [finding.to_dict() for finding in findings],
            "escalation_edges": _edge_dicts(before_graph.escalation_edges),
            "review_edges": _edge_dicts(before_graph.review_edges),
            "escalation_paths": [item.to_dict() for item in checked_paths.escalation_paths],
        },
        "remediation": {
            **remediation.to_dict(),
            "policy": path.relative_to(ROOT).as_posix(),
            "fixed_policy_file": f"{spec['id']}.remediated.secpol",
            "fixed_policy_sha256": fixed_sha256,
        },
        "after": {
            "type_count": len(fixed_policy.types),
            "finding_count": len(fixed_findings),
            "findings": [finding.to_dict() for finding in fixed_findings],
            "escalation_edges": _edge_dicts(after_graph.escalation_edges),
            "review_edges": _edge_dicts(after_graph.review_edges),
            "escalation_paths": [item.to_dict() for item in fixed_checked_paths.escalation_paths],
        },
        "invariants": {
            "remediation_reports_zero_chains": remediation.after_chains == 0,
            "reanalyzed_zero_escalation_paths": not after_graph.escalation_paths,
            "review_edges_preserved": {
                (edge.src, edge.dst, edge.mechanism) for edge in before_graph.review_edges
            }
            == {
                (edge.src, edge.dst, edge.mechanism) for edge in after_graph.review_edges
            },
        },
        "limitations": [
            "Parser acceptance does not establish QNX secpolcompile compatibility.",
            "Static remediation is not proof of runtime enforcement or policy security.",
            "Upstream runtime claims have not been independently reproduced here.",
        ],
    }


def build_report(output_dir: Path | None = None) -> dict[str, Any]:
    """Build reports and, optionally, write each validated remediation policy."""
    reports = [build_policy_report(spec, output_dir) for spec in POLICIES]
    return {
        "schema_version": 1,
        "report_kind": "external-qnx-policy-static-audit",
        "tool": "secpol-audit",
        "execution_scope": "host-side only; QNX secpolcompile and runtime enforcement not performed",
        "policies": reports,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts" / "external-policy-audits",
        help="Directory for one JSON report per policy and the combined index",
    )
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    report = build_report(args.output_dir)
    for item in report["policies"]:
        output = args.output_dir / f"{item['id']}.json"
        output.write_text(json.dumps(item, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(
            f"{item['id']}: types={item['before']['type_count']} "
            f"findings={item['before']['finding_count']} "
            f"chains={len(item['before']['escalation_paths'])} "
            f"after_chains={len(item['after']['escalation_paths'])} "
            f"review_preserved={item['invariants']['review_edges_preserved']}"
        )
    index = args.output_dir / "index.json"
    index.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if not all(
        all(item["invariants"].values()) for item in report["policies"]
    ):
        raise SystemExit("External policy audit invariant failed; inspect generated reports.")
    print(f"Reports written to {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
