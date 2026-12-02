from __future__ import annotations

import hashlib
import json
from pathlib import Path

from scripts.verify_evidence_manifest import verify_manifest


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fixture(tmp_path: Path) -> Path:
    (tmp_path / "policy.secpol").write_text("policy", encoding="utf-8")
    (tmp_path / "evidence" / "qemu_logs").mkdir(parents=True)
    log = tmp_path / "evidence" / "qemu_logs" / "run.log"
    log.write_text("booted", encoding="utf-8")
    data = {
        "source_commit": "a" * 40,
        "capture_date": "2026-12-01T12:00:00Z",
        "policies_sha256": {"policy.secpol": _digest(tmp_path / "policy.secpol")},
        "evidence_logs_sha256": {"evidence/qemu_logs/run.log": _digest(log)},
        "retained_logs_not_recaptured": {"logs": [], "note": "No retained logs."},
    }
    manifest = tmp_path / "evidence" / "MANIFEST.json"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    return manifest


def test_valid_manifest_passes(tmp_path: Path) -> None:
    assert verify_manifest(tmp_path, _fixture(tmp_path)) == []


def test_hash_mismatch_fails(tmp_path: Path) -> None:
    manifest = _fixture(tmp_path)
    (tmp_path / "policy.secpol").write_text("tampered", encoding="utf-8")
    assert any("SHA-256 mismatch" in item for item in verify_manifest(tmp_path, manifest))


def test_missing_log_fails(tmp_path: Path) -> None:
    manifest = _fixture(tmp_path)
    (tmp_path / "evidence" / "qemu_logs" / "run.log").unlink()
    assert any("file is missing" in item for item in verify_manifest(tmp_path, manifest))


def test_duplicate_policy_basename_is_ambiguous(tmp_path: Path) -> None:
    manifest = _fixture(tmp_path)
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "policy.secpol").write_text("second", encoding="utf-8")
    assert any("expected one repository file" in item for item in verify_manifest(tmp_path, manifest))


def test_bad_source_commit_fails(tmp_path: Path) -> None:
    manifest = _fixture(tmp_path)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["source_commit"] = "main"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    assert any("source_commit" in item for item in verify_manifest(tmp_path, manifest))


def test_log_path_traversal_is_rejected(tmp_path: Path) -> None:
    manifest = _fixture(tmp_path)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["evidence_logs_sha256"] = {"../../outside.log": "0" * 64}
    manifest.write_text(json.dumps(data), encoding="utf-8")
    assert any("escapes repository root" in item for item in verify_manifest(tmp_path, manifest))


def test_symlink_to_outside_log_is_rejected(tmp_path: Path) -> None:
    manifest = _fixture(tmp_path)
    outside = tmp_path.parent / "outside-evidence.log"
    outside.write_text("outside", encoding="utf-8")
    link = tmp_path / "evidence" / "qemu_logs" / "outside.log"
    link.symlink_to(outside)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["evidence_logs_sha256"]["evidence/qemu_logs/outside.log"] = _digest(outside)
    manifest.write_text(json.dumps(data), encoding="utf-8")
    assert any("escapes repository root" in item for item in verify_manifest(tmp_path, manifest))
