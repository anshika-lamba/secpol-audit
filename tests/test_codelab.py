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
            assert parsed.hostname == "github.com", f"External host is not allowed: {value}"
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
