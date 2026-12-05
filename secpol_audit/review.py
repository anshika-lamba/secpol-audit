"""Evidence-grounded, read-only policy review workflow.

The reviewer composes existing deterministic analysis and the validated explainer.
It does not create findings, alter severities, mutate policy files, or claim runtime proof.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from secpol_audit.checks import run_all_checks
from secpol_audit.explain import (
    AnthropicProvider,
    Cache,
    TemplateProvider,
    build_facts,
    explain_findings,
)
from secpol_audit.parser_ifs import parse_ifs_file
from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.remediate import remediate_policy_text

REVIEW_SCHEMA = "secpol-audit.review/1"


def build_review(
    policy_path: Path,
    *,
    ifs_path: Path | None = None,
    provider_name: str = "template",
    model: str = "",
    cache_dir: Path | None = None,
    offline: bool = False,
) -> dict[str, Any]:
    """Analyze one policy and produce a structured, evidence-bounded review."""
    policy = parse_secpol_file(policy_path)
    ifs = parse_ifs_file(ifs_path) if ifs_path else None
    findings, path_result = run_all_checks(policy, ifs=ifs, include_paths=True)

    source_text = policy_path.read_text(encoding="utf-8")
    remediation = remediate_policy_text(source_text, str(policy_path), ifs=ifs)
    facts = build_facts(
        findings,
        path_result,
        remediation.cut_edges,
        sorted(policy.types),
        remediation_verified=remediation.after_chains == 0,
        remediation_after_chains=remediation.after_chains,
    )

    ids = list(facts["findings"])
    if provider_name == "anthropic":
        provider: Any = AnthropicProvider(
            model or os.environ.get("SECPOL_AUDIT_MODEL", "claude-sonnet-5-5"),
            os.environ.get("ANTHROPIC_API_KEY"),
        )
    else:
        provider = TemplateProvider()

    explanations = explain_findings(
        facts,
        ids,
        provider,
        cache=Cache(cache_dir),
        offline=offline,
        model=model,
    ) if ids else []

    decision = "NEEDS_REVIEW" if findings else "PASS"
    return {
        "schema": REVIEW_SCHEMA,
        "decision": decision,
        "decision_basis": (
            "One or more deterministic analyzer findings require engineering review."
            if findings
            else "No findings were emitted by the enabled checks for this input; this is not a proof of security."
        ),
        "scope": {
            "policy": str(policy_path),
            "ifs": str(ifs_path) if ifs_path else None,
            "analysis": "deterministic static analysis and modeled privilege paths",
            "runtime_evidence": "NOT_PROVIDED",
            "qnx_target_execution": False,
        },
        "summary": {
            "types": len(policy.types),
            "findings": len(findings),
            "escalation_paths": len(path_result.escalation_paths),
            "review_edges": len(path_result.review_edges),
            "failing_findings": sum(1 for item in findings if item.severity.is_failing),
        },
        "findings": [
            {
                "id": f"F{i}",
                **f.to_dict(),
            }
            for i, f in enumerate(findings, 1)
        ],
        "explanations": explanations,
        "remediation": facts["remediation"],
        "limitations": [
            "This report is based on static analysis; it does not establish what a running QNX kernel allowed.",
            "No QNX target, QEMU instance, syscall probe, or libsecpolev event stream was executed or supplied by this command.",
            "Remediation is a proposed in-memory rewrite and is not applied to the source policy.",
            "PASS means no findings were emitted by the enabled checks for these inputs; it is not a proof of security or a security certification.",
            "Model-assisted explanations are advisory, citation-validated, and cannot change findings, severities, or the decision.",
        ],
    }


def format_review(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"secpol-audit review: {report['decision']}",
        f"Policy: {report['scope']['policy']}",
        f"Types: {summary['types']} | Findings: {summary['findings']} | "
        f"Escalation paths: {summary['escalation_paths']}",
        f"Runtime evidence: {report['scope']['runtime_evidence']}",
        "",
        report["decision_basis"],
        "",
    ]
    for finding, explanation in zip(report["findings"], report["explanations"]):
        location = finding.get("location")
        if isinstance(location, dict):
            location = f"{location.get('file', '?')}:{location.get('line', '?')}:{location.get('col', '?')}"
        lines.extend([
            f"{finding['id']} [{finding['severity']}] {finding['rule_id']} at {location or '-'}",
            f"  Finding: {finding['message']}",
            f"  Why: {explanation['why_it_matters']}",
            f"  Suggested action: {explanation['suggested_action']}",
            f"  Grounding: {', '.join(explanation['cites'])} ({explanation['source']})",
            "",
        ])
    lines.extend(["Limitations:"] + [f"- {item}" for item in report["limitations"]])
    return "\n".join(lines) + "\n"


def _cmd_review(args: argparse.Namespace) -> int:
    policy_path = Path(args.secpol)
    if not policy_path.is_file():
        sys.stderr.write(f"ERROR: policy file not found: {policy_path}\n")
        return 2
    ifs_path = Path(args.ifs) if args.ifs else None
    if ifs_path is not None and not ifs_path.is_file():
        sys.stderr.write(f"ERROR: IFS file not found: {ifs_path}\n")
        return 2

    report = build_review(
        policy_path,
        ifs_path=ifs_path,
        provider_name=args.provider,
        model=args.model,
        cache_dir=Path(args.cache_dir) if args.cache_dir else None,
        offline=args.offline,
    )
    output = json.dumps(report, indent=2) + "\n" if args.format == "json" else format_review(report)
    if args.output:
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 1 if report["decision"] == "NEEDS_REVIEW" else 0


def register(sub: Any) -> None:
    parser = sub.add_parser(
        "review",
        help="Produce an evidence-grounded, read-only QNX security-policy review",
        description="Run deterministic analysis and generate a cited review. Runtime proof is never inferred.",
    )
    parser.add_argument("secpol", help="Path to QNX 8.0 .secpol policy file")
    parser.add_argument("--ifs", help="Optional matching build.ifs file")
    parser.add_argument("--provider", choices=("template", "anthropic"), default="template")
    parser.add_argument("--model", default=os.environ.get("SECPOL_AUDIT_MODEL", "claude-sonnet-5-5"))
    parser.add_argument("--cache-dir", help="Directory for cached model explanations")
    parser.add_argument("--offline", action="store_true", help="Never call a model API")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", "-o", help="Write report to a file instead of stdout")
    parser.set_defaults(func=_cmd_review)
