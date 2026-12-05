"""Remediation-engine evidence pipeline: provenance, equivalence and live-log validation."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from harness.verify_engine_fix import validate_engine_fix  # noqa: E402
from secpol_audit.equiv import compare_policies  # noqa: E402
from secpol_audit.remediate import remediate_policy_text  # noqa: E402

MUT = REPO_ROOT / "qnx_demo/mutants"
FIXTURE = REPO_ROOT / "tests/fixtures/sample_qemu_logs/M3_engine_fixed.log"
SOURCE = MUT / "M3_2hop_escalate.secpol"

# Pinned so a change to the remediation rewrite is a conscious, reviewed event: the engine
# output is the policy intended for the live boot (`make qemu-m3-engine-fixed`).
ENGINE_OUTPUT_SHA256 = "e7ca03cda93131e4c764bb8f810c8cfefbb1e449f638c782a66c9b9f97203777"


def _engine_text() -> str:
    return remediate_policy_text(SOURCE.read_text(encoding="utf-8"), str(SOURCE)).fixed_text


def _booted(tmp_path: Path, text: str | None = None) -> Path:
    p = tmp_path / "M3_engine_fixed.secpol"
    p.write_text(_engine_text() if text is None else text, encoding="utf-8")
    return p


def test_engine_output_is_deterministic_and_pinned() -> None:
    a, b = _engine_text(), _engine_text()
    assert a == b
    assert hashlib.sha256(a.encode()).hexdigest() == ENGINE_OUTPUT_SHA256


def test_engine_keeps_hop1_and_cuts_hop2() -> None:
    r = remediate_policy_text(SOURCE.read_text(encoding="utf-8"), str(SOURCE))
    assert [(c.source, c.target) for c in r.cut_edges] == [("diag_helper_t", "can_hal_t")]
    assert r.before_chains == 1 and r.after_chains == 0
    assert "settypeid:diag_helper_t" in r.fixed_text, "the legitimate first transition must survive"


# --- equivalence ------------------------------------------------------------


def test_booted_hand_fixes_are_not_the_engine_output() -> None:
    """Documented gap: existing live captures booted hand-written fixes, not engine output."""
    c = compare_policies((MUT / "M3_fixed.secpol").read_text(), _engine_text(), "M3_fixed", "engine")
    assert c["relation"] == "incomparable"
    assert any("ivi_ui_t -> diag_helper_t" in x for x in c["only_in_b"])
    c1 = compare_policies((MUT / "M1_no_connect.secpol").read_text(), _engine_text(), "M1", "engine")
    assert c1["relation"] == "incomparable"
    assert any("channel_connect" in x for x in c1["only_in_a"])


def test_equivalence_ignores_comments_and_layout() -> None:
    text = _engine_text()
    reflowed = "# extra comment\n" + text.replace("\n\n", "\n\n\n") + "\n# trailing\n"
    assert compare_policies(text, reflowed)["equivalent"]


def test_equivalence_detects_a_single_added_permission() -> None:
    text = _engine_text()
    plus = text + "allow planner_t diag_helper_t : channel connect;\n"
    c = compare_policies(text, plus)
    assert c["relation"] == "b_grants_more" and len(c["only_in_b"]) == 1


# --- verifier ---------------------------------------------------------------


def test_verifier_accepts_a_consistent_synthetic_run_only_when_allowed(tmp_path: Path) -> None:
    booted = _booted(tmp_path)
    assert validate_engine_fix(SOURCE, booted, FIXTURE, allow_synthetic=True) == []
    strict = validate_engine_fix(SOURCE, booted, FIXTURE)
    assert strict == ["synthetic fixture is not acceptable as live QEMU evidence"]


def test_verifier_rejects_a_hand_written_policy_as_provenance(tmp_path: Path) -> None:
    booted = _booted(tmp_path, (MUT / "M3_fixed.secpol").read_text())
    failures = validate_engine_fix(SOURCE, booted, FIXTURE, allow_synthetic=True)
    assert any("NOT byte-identical" in f for f in failures)


def _log(tmp_path: Path, transform) -> Path:
    p = tmp_path / "log.txt"
    p.write_text(transform(FIXTURE.read_text()), encoding="utf-8")
    return p


@pytest.mark.parametrize(
    "transform,needle",
    [
        (lambda t: t.replace("HOP2_SPAWN=DENIED errno=1", "HOP2_SPAWN=OK child_pid=4107"), "hop 2 must be DENIED"),
        (lambda t: t.replace("HOP1_SPAWN=OK child_pid=4106", "HOP1_SPAWN=DENIED errno=1"), "hop 1 must still be permitted"),
        (lambda t: t + "HOP1_SETUP_ERROR=ERROR errno=22 source=posix_spawn\\n", "probe record 'HOP1_SETUP_ERROR='"),
        (lambda t: t + "HOP2_SETUP_ERROR=ERROR errno=22 source=posix_spawn\\n", "probe record 'HOP2_SETUP_ERROR='"),
        (lambda t: t.replace("DIRECT_RESULT=DENIED errno=1", "DIRECT_RESULT=GRANTED coid=1"), "direct connection must be DENIED"),
        (lambda t: t.replace("DIAG_HELPER_START pid=4106", "DIAG_HELPER_START pid=9999"), "lineage mismatch"),
        (lambda t: t.replace("DIAG_HELPER_START pid=4106\n", ""), "DIAG_HELPER_START marker missing"),
        (lambda t: t.replace("HOP2_SPAWN=DENIED errno=1 (Operation not permitted)\n", "HOP2_SPAWN=DENIED errno=1 (x)\nHOP2_SPAWN=DENIED errno=1 (x)\n"), "occurs 2 time(s)"),
        (lambda t: t + "HOP2_RESULT=GRANTED coid=1\n", "second-hop"),
        (lambda t: t.replace("=== SECPOL_AUDIT_DONE ===\n", ""), "completion marker missing"),
        (lambda t: t.replace("M3_engine_fixed", "M3_fixed"), "expected mutant"),
        (lambda t: t.replace("can_hal_t            /proc/boot/can_server", "-                    /proc/boot/can_server"), "can_server must run as can_hal_t"),
    ],
)
def test_verifier_fails_closed_on_each_violation(tmp_path: Path, transform, needle: str) -> None:
    failures = validate_engine_fix(SOURCE, _booted(tmp_path), _log(tmp_path, transform), allow_synthetic=True)
    assert any(needle in f for f in failures), failures


def test_verifier_cannot_pass_without_a_live_log(tmp_path: Path) -> None:
    failures = validate_engine_fix(SOURCE, _booted(tmp_path), tmp_path / "missing.log")
    assert failures and "QEMU log missing" in failures[0]


def test_verifier_cli_exit_codes(tmp_path: Path) -> None:
    script = REPO_ROOT / "harness/verify_engine_fix.py"
    base = [sys.executable, str(script), "--source", str(SOURCE), "--policy", str(_booted(tmp_path)), "--log", str(FIXTURE)]
    r = subprocess.run(base, capture_output=True, text=True)
    assert r.returncode == 1 and "synthetic fixture" in r.stderr  # a fixture never passes as live evidence


@pytest.mark.skipif(shutil.which("make") is None, reason="make not installed")
def test_makefile_target_generates_policy_from_the_engine() -> None:
    r = subprocess.run(
        ["make", "-n", "-C", str(REPO_ROOT / "qnx_demo"), "m3-engine-fixed-image", "CC=true", "SECPOLCOMPILE=true", "MKIFS=true"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    assert "secpol_audit fix mutants/M3_2hop_escalate.secpol --out build/M3_engine_fixed.secpol" in r.stdout
    assert "M3_engine_fixed.secpol.bin" in r.stdout and "@MUTANT_NAME@|M3_engine_fixed|g" in r.stdout



def test_verifier_compares_booted_policy_as_raw_bytes(tmp_path: Path) -> None:
    # Universal-newline text reads would normalize this to the engine output.
    # The QNX image input must instead match the generated policy byte-for-byte.
    crlf = _engine_text().replace("\n", "\r\n").encode("utf-8")
    booted = tmp_path / "M3_engine_fixed_crlf.secpol"
    booted.write_bytes(crlf)
    failures = validate_engine_fix(SOURCE, booted, FIXTURE, allow_synthetic=True)
    assert any("NOT byte-identical" in failure for failure in failures)
