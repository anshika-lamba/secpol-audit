from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from harness import verify_engine_fix
from secpol_audit.demo import step_boundary
from secpol_audit.remediate import remediate_policy_text

REPO_ROOT = Path(__file__).resolve().parents[1]
MUTANTS = REPO_ROOT / "qnx_demo" / "mutants"


def _boundary_root(tmp_path: Path, *, include_log: bool = True) -> Path:
    source_dir = tmp_path / "qnx_demo" / "mutants"
    source_dir.mkdir(parents=True)
    shutil.copyfile(MUTANTS / "M3_2hop_escalate.secpol", source_dir / "M3_2hop_escalate.secpol")
    shutil.copyfile(MUTANTS / "M3_fixed.secpol", source_dir / "M3_fixed.secpol")
    build_dir = tmp_path / "qnx_demo" / "build"
    build_dir.mkdir(parents=True)
    src = source_dir / "M3_2hop_escalate.secpol"
    engine_output = remediate_policy_text(src.read_text(encoding="utf-8"), str(src)).fixed_text
    (build_dir / "M3_engine_fixed.secpol").write_text(engine_output, encoding="utf-8")
    evidence = tmp_path / "evidence"
    log_bytes = b"committed QEMU serial log"
    if include_log:
        log = evidence / "qemu_logs" / "M3_engine_fixed.log"
        log.parent.mkdir(parents=True)
        log.write_bytes(log_bytes)
    index = evidence / "run_48" / "ARTIFACT_INDEX.json"
    index.parent.mkdir(parents=True)
    index.write_text(json.dumps({"evidence_logs_sha256": {"M3_engine_fixed.log": hashlib.sha256(log_bytes).hexdigest()}}), encoding="utf-8")
    return tmp_path


def test_boundary_fails_when_engine_verifier_reports_failure(tmp_path: Path, monkeypatch) -> None:
    root = _boundary_root(tmp_path)
    monkeypatch.setattr(
        verify_engine_fix,
        "validate_engine_fix",
        lambda *_args, **_kwargs: ["booted policy digest mismatch"],
    )

    step = step_boundary(root)

    assert not step.ok
    assert step.data["engine_fix_status"].startswith("FAIL:")
    assert any("booted policy digest mismatch" in line for line in step.lines)


def test_boundary_fails_when_engine_qemu_log_is_missing(tmp_path: Path) -> None:
    step = step_boundary(_boundary_root(tmp_path, include_log=False))

    assert not step.ok
    assert step.data["engine_fix_status"].startswith("FAIL:")
    assert any("evidence unavailable or invalid" in line for line in step.lines)


def test_boundary_fails_closed_if_engine_verifier_raises(tmp_path: Path, monkeypatch) -> None:
    root = _boundary_root(tmp_path)

    def explode(*_args, **_kwargs):
        raise RuntimeError("simulated verifier crash")

    monkeypatch.setattr(verify_engine_fix, "validate_engine_fix", explode)
    step = step_boundary(root)

    assert not step.ok
    assert "RuntimeError: simulated verifier crash" in " ".join(step.lines)


def test_boundary_passes_only_when_engine_verifier_passes(tmp_path: Path, monkeypatch) -> None:
    root = _boundary_root(tmp_path)
    monkeypatch.setattr(verify_engine_fix, "validate_engine_fix", lambda *_args, **_kwargs: [])

    step = step_boundary(root)

    assert step.ok
    assert step.data["engine_fix_status"] == "PASS"


def test_boundary_marks_historical_engine_output_not_yet_booted(tmp_path: Path) -> None:
    root = _boundary_root(tmp_path)
    built = root / "qnx_demo" / "build" / "M3_engine_fixed.secpol"
    built.write_text("historical engine output from an older analyzer", encoding="utf-8")

    step = step_boundary(root)

    assert step.ok
    assert step.data["engine_fix_status"] == "NOT YET BOOTED"
    assert any("Run 48 is a historical replay fixture" in line for line in step.lines)
