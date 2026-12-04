from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GRADER = ROOT / "codelab" / "grade_challenge.py"
CHALLENGE = ROOT / "codelab" / "starter" / "challenge.secpol"
SOLUTION = ROOT / "codelab" / "starter" / "challenge_solution.secpol"


def run_grade(path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(GRADER), str(path)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def test_vulnerable_challenge_is_rejected_with_actionable_reasons() -> None:
    result = run_grade(CHALLENGE)
    assert result.returncode == 1
    assert "unsafe settypeid transition(s) remain" in result.stdout
    assert "static escalation path(s) remain" in result.stdout


def test_reference_solution_passes_and_preserves_legitimate_functionality() -> None:
    result = run_grade(SOLUTION)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "required functionality preserved" in result.stdout


def test_over_pruned_policy_is_rejected(tmp_path: Path) -> None:
    pruned = tmp_path / "pruned.secpol"
    pruned.write_text(
        "type sensor_hal_t;\ntype logger_helper_t;\ntype web_ui_t;\n",
        encoding="utf-8",
    )
    result = run_grade(pruned)
    assert result.returncode == 1
    assert "required challenge types missing" not in result.stdout
    assert "required functionality removed" in result.stdout
