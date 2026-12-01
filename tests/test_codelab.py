"""Tests for the standalone QNX 8.0 codelab and its teaching contracts."""
from __future__ import annotations
from pathlib import Path
import subprocess
import sys
from secpol_audit.checks import run_all_checks
from secpol_audit.parser_secpol import parse_secpol_file

REPO_ROOT = Path(__file__).resolve().parent.parent

def test_codelab_docs_and_steps_exist_with_zero_external_urls() -> None:
    md_path = REPO_ROOT / "codelab" / "README.md"
    html_path = REPO_ROOT / "docs" / "codelab" / "index.html"
    assert md_path.is_file() and html_path.is_file()
    md_text = md_path.read_text(encoding="utf-8")
    html_text = html_path.read_text(encoding="utf-8")
    for step in range(9):
        assert f"Step {step}" in md_text
        assert f"Step {step}" in html_text
    assert "http://" not in html_text and "https://" not in html_text
    assert 'aria-current", i === active ? "step" : "false"' in html_text
    assert 'setAttribute("role", "progressbar")' in html_text
    assert "aria-valuenow" in html_text
    assert "prefers-reduced-motion:reduce" in html_text
    assert "Learning objective" in html_text
    assert "Common failure and diagnosis" in html_text
    assert "Evidence class" in html_text
    assert "ArrowRight" in html_text and "ArrowLeft" in html_text

def test_codelab_lesson_contract_and_scripts_exist() -> None:
    readme = (REPO_ROOT / "codelab" / "README.md").read_text(encoding="utf-8")
    for term in ("Learning objective:", "Prerequisites:", "Expected output:",
                 "Explanation:", "Common failure and diagnosis:", "Evidence class:",
                 "Knowledge check:", "FRESH_QNX_QEMU", "HISTORICAL_REPLAY",
                 "STATIC_ONLY", "SYSCALL_ONLY_UNOBSERVABLE", "OBSERVED_AND_CORRELATED"):
        assert term in readme
    for relative in (
        "codelab/run_resource_manager.sh", "codelab/run_generated_remediation.sh",
        "codelab/resource_manager.ifs.in", "codelab/starter/resource_manager.secpol",
        "codelab/check_challenge.py", "codelab/evidence-lab.md",
        "codelab/BLUEPRINT_COMPARISON.md", "codelab/VALIDATION.md",
    ):
        assert (REPO_ROOT / relative).is_file(), relative

def test_resource_manager_source_is_persistent_and_policy_aware() -> None:
    source = (REPO_ROOT / "codelab/starter/minimal_resmgr.c").read_text(encoding="utf-8")
    assert "secpol_resmgr_attach(" in source
    assert "dispatch_block(ctp)" in source
    assert "dispatch_handler(ctp)" in source
    assert "RESOURCE_MANAGER=READY" in source
    assert "Host syntax-check build only" in source

def test_codelab_starter_policies_parse_and_validate() -> None:
    vuln = parse_secpol_file(REPO_ROOT / "codelab/starter/vulnerable.secpol")
    vuln_findings, vuln_paths = run_all_checks(vuln, include_paths=True)
    assert vuln_paths.escalation_paths
    assert any(f.rule_id == "ESCALATION_CHAIN" for f in vuln_findings)

    fixed = parse_secpol_file(REPO_ROOT / "codelab/starter/fixed.secpol")
    fixed_findings, fixed_paths = run_all_checks(fixed, include_paths=True)
    assert not fixed_paths.escalation_paths
    assert not any(f.severity.value in ("CRITICAL", "WARNING") for f in fixed_findings)

    resource = parse_secpol_file(REPO_ROOT / "codelab/starter/resource_manager.secpol")
    _, resource_paths = run_all_checks(resource, include_paths=True)
    assert not resource_paths.escalation_paths

    chal = parse_secpol_file(REPO_ROOT / "codelab/starter/challenge.secpol")
    chal_findings, chal_paths = run_all_checks(chal, include_paths=True)
    assert chal_paths.escalation_paths
    assert any(f.rule_id == "ESCALATION_CHAIN" for f in chal_findings)

    sol = parse_secpol_file(REPO_ROOT / "codelab/starter/challenge_solution.secpol")
    sol_findings, sol_paths = run_all_checks(sol, include_paths=True)
    assert not sol_paths.escalation_paths
    assert not any(f.rule_id == "ESCALATION_CHAIN" for f in sol_findings)

def test_challenge_solution_is_minimal_and_preserves_functionality() -> None:
    result = subprocess.run(
        [sys.executable, "codelab/check_challenge.py", "codelab/starter/challenge_solution.secpol"],
        cwd=REPO_ROOT, check=False, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "exactly one settypeid edge removed" in result.stdout.lower()
