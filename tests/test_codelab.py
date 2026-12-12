"""Tests for Workstream B: Standalone QNX 8.0 Codelab & Starter Kit."""

from __future__ import annotations

from pathlib import Path

from secpol_audit.checks import run_all_checks
from secpol_audit.parser_secpol import parse_secpol_file

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_codelab_docs_and_steps_use_only_repository_external_links() -> None:
    md_path = REPO_ROOT / "codelab" / "README.md"
    html_path = REPO_ROOT / "docs" / "codelab" / "index.html"
    assert md_path.is_file()
    assert html_path.is_file()

    md_text = md_path.read_text(encoding="utf-8")
    html_text = html_path.read_text(encoding="utf-8")

    for step in ("Step 0", "Step 1", "Step 2", "Step 3", "Step 4", "Step 5", "Step 6", "Step 7"):
        assert step in md_text, f"Missing {step} in codelab/README.md"
        assert step in html_text, f"Missing {step} in docs/codelab/index.html"

    # Validate actual navigation/resource URLs, not arbitrary text in inline
    # JavaScript or shell examples (which legitimately contain clone URLs).
    from html.parser import HTMLParser
    from urllib.parse import urlsplit

    class HtmlResourceUrls(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.urls: list[str] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            del tag
            self.urls.extend(
                value
                for name, value in attrs
                if name in {"href", "src", "action"} and value
            )

    resources = HtmlResourceUrls()
    resources.feed(html_text)
    repository_path = "/anshika-lamba/secpol-audit"
    for value in resources.urls:
        parsed = urlsplit(value)
        if parsed.scheme or parsed.netloc:
            assert parsed.scheme == "https", f"Non-HTTPS resource URL: {value}"
            assert parsed.hostname in {"github.com", "www.qnx.com"}, f"External host is not allowed: {value}"
            if parsed.hostname == "github.com":
                assert (
                    parsed.path == repository_path
                    or parsed.path.startswith(repository_path + "/")
                ), f"URL escapes the project repository: {value}"
    assert "Choose your route before Step 00" in html_text
    assert "ROUTE A · HOST / OFFLINE" in html_text
    assert "ROUTE B · LIVE QNX 8.0 QEMU" in html_text
    assert "python3 harness/verify_codelab_resmgr.py evidence/qemu_logs/codelab_resmgr.log" in html_text
    assert "This verifies a HISTORICAL QNX 8.0 QEMU log on your host." in html_text
    assert "Choose your execution route" in md_text
    assert "Route A — HOST / OFFLINE alternative" in md_text
    assert "Choose your route first" in (REPO_ROOT / "codelab" / "LEARNER_MAP.md").read_text(encoding="utf-8")
    assert 'aria-current", i === active ? "step" : "false"' in html_text
    assert 'role", "progressbar"' in html_text
    assert 'aria-valuenow' in html_text


def test_codelab_starter_policies_parse_and_validate() -> None:
    vuln = parse_secpol_file(REPO_ROOT / "codelab" / "starter" / "vulnerable.secpol")
    vuln_findings, vuln_paths = run_all_checks(vuln, include_paths=True)
    assert len(vuln_paths.escalation_paths) >= 1
    assert any(f.rule_id == "ESCALATION_CHAIN" for f in vuln_findings)

    fixed = parse_secpol_file(REPO_ROOT / "codelab" / "starter" / "fixed.secpol")
    fixed_findings, fixed_paths = run_all_checks(fixed, include_paths=True)
    assert len(fixed_paths.escalation_paths) == 0
    assert not any(f.severity.value in ("CRITICAL", "WARNING") for f in fixed_findings)

    chal = parse_secpol_file(REPO_ROOT / "codelab" / "starter" / "challenge.secpol")
    chal_findings, chal_paths = run_all_checks(chal, include_paths=True)
    assert len(chal_paths.escalation_paths) >= 1
    assert any(f.rule_id == "ESCALATION_CHAIN" for f in chal_findings)

    sol = parse_secpol_file(REPO_ROOT / "codelab" / "starter" / "challenge_solution.secpol")
    sol_findings, sol_paths = run_all_checks(sol, include_paths=True)
    assert len(sol_paths.escalation_paths) == 0
    assert not any(f.rule_id == "ESCALATION_CHAIN" for f in sol_findings)


def test_qnx_claat_source_has_required_metadata_and_step_durations() -> None:
    path = Path(__file__).parents[1] / "codelab" / "secpol-audit-qnx8.md"
    source = path.read_text(encoding="utf-8")
    metadata = source.split("\n\n", 1)[0]
    fields = {
        line.split(":", 1)[0].strip(): line.split(":", 1)[1].strip()
        for line in metadata.splitlines()
        if ":" in line
    }

    assert fields["id"] == path.stem
    assert fields["title"]
    assert fields["summary"]
    assert len([item for item in fields["categories"].split(",") if item.strip()]) in (1, 2)
    assert fields["tags"] in {"beginner", "intermediate", "advanced"}
    assert fields["status"] == "draft"
    assert fields["published"].count("-") == 2

    steps = [line for line in source.splitlines() if line.startswith("## Step ")]
    assert len(steps) == 8
    for step in steps:
        start = source.index(step) + len(step)
        following = source[start:].splitlines()
        assert any(line.startswith("Duration: ") for line in following[:3]), step


def test_reference_challenge_solution_passes_public_cli_grader() -> None:
    import subprocess
    import sys

    result = subprocess.run(
        [
            sys.executable,
            "codelab/grade_challenge.py",
            "codelab/starter/challenge_solution.secpol",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_codelab_commands_routes_and_final_challenge_match_public_interfaces() -> None:
    html = (REPO_ROOT / "docs" / "codelab" / "index.html").read_text(encoding="utf-8")
    readme = (REPO_ROOT / "codelab" / "README.md").read_text(encoding="utf-8")

    # Build Doctor's secpol_path parameter is keyword-only; the public CLI
    # subcommand is "fix", not the nonexistent "remediate".
    import inspect
    from secpol_audit.service import SecpolPlatformService

    parameter = inspect.signature(SecpolPlatformService.run_build_doctor).parameters["secpol_path"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert "secpol_path='qnx_demo/mutants/M3_blast_escalate.secpol'" in html
    assert "secpol-audit fix qnx_demo/mutants/M3_blast_escalate.secpol --patch" in html
    assert "secpol-audit remediate" not in html

    # The challenge's copied command must contain real line breaks at runtime,
    # not literal backslash-n text in the rendered <pre>.
    step7 = html.split('title: "Step 7 — Graded Hands-On Challenge"', 1)[1].split(
        "    expected:", 1
    )[0]
    assert "\\\\n" not in step7
    assert 'challenge: true' in step7
    assert "Final challenge files" in html
    assert "../../codelab/starter/challenge.secpol" in html
    assert "../../codelab/grade_challenge.py" in html
    assert "challenge_solution.secpol" in html

    # Host route is usable without QNX; live route lists actual prerequisites.
    assert "ROUTE A — HOST ONLY" in html
    assert "qnx_demo/build/M3_engine_fixed.preview.secpol" not in html
    assert "sudo apt install qemu-system-x86" in html
    assert "QNX SDK is separately licensed" not in html  # wording is intentionally concise
    assert "QNX Software Center" in html
    assert "secpol-audit check /tmp/M3_engine_fixed.preview.secpol --no-secpolcompile" in html

    assert "secpol_path='qnx_demo/mutants/M3_blast_escalate.secpol'" in readme
    assert "secpol-audit remediate" not in readme
    assert "Final Hands-On Challenge" in readme
    assert "sudo apt install qemu-system-x86" in readme
    assert "SYSCALL_ONLY_UNOBSERVABLE" in readme
