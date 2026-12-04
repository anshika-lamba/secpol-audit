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
        "evidence_logs_sha256": {"qemu_logs/run.log": _digest(log)},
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
    data["evidence_logs_sha256"]["qemu_logs/outside.log"] = _digest(outside)
    manifest.write_text(json.dumps(data), encoding="utf-8")
    assert any("escapes repository root" in item for item in verify_manifest(tmp_path, manifest))


def _strict_v2_manifest(tmp_path: Path) -> Path:
    manifest_path = _fixture(tmp_path)
    build = tmp_path / "qnx_demo" / "build"
    build.mkdir(parents=True)
    generated = build / "generated.secpol"
    compiled = build / "compiled.secpol.bin"
    image = build / "system.ifs"
    generated.write_text("generated policy", encoding="utf-8")
    compiled.write_bytes(b"compiled policy")
    image.write_bytes(b"qnx image")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    stamp = data["capture_date"]
    data.update({
        "schema_version": 2,
        "generated_policies_sha256": {"generated.secpol": _digest(generated)},
        "compiled_policies_sha256": {"compiled.secpol.bin": _digest(compiled)},
        "images_sha256": {"system.ifs": _digest(image)},
        "build_command": "make qemu-sentry",
        "integrity_statement": "SHA-256 detects drift; it does not authenticate origin.",
        "attestation": "Unsigned receipt; capture origin requires separate attestation.",
        "capture": {
            "kind": "fresh_qemu",
            "receipt_generated_at_utc": stamp,
            "source_commit": data["source_commit"],
            "repository": "owner/repo",
            "workflow": {
                "name": "QNX Live Capture",
                "run_id": "12345",
                "run_attempt": "1",
                "run_url": "https://github.com/owner/repo/actions/runs/12345",
                "event": "workflow_dispatch",
                "ref": "refs/heads/main",
            },
            "runner": {"os": "Linux", "architecture": "X64"},
        },
        "environment": {
            "qnx_sdp_baseline": "com.qnx.qnx800",
            "qnx_sdp_version": "QNX SDP 8.0",
            "qnx_target": "/opt/qnx/target/qnx8",
            "qcc_version": "QNX qcc 8.0",
            "qemu_version": "QEMU 9.0",
            "qnx_host_toolchain_root": "/opt/qnx/host/linux/x86_64",
        },
    })
    manifest_path.write_text(json.dumps(data), encoding="utf-8")
    return manifest_path


def test_strict_capture_provenance_accepts_complete_schema_v2(tmp_path: Path) -> None:
    manifest = _strict_v2_manifest(tmp_path)
    assert verify_manifest(
        tmp_path, manifest, require_capture_provenance=True,
        expected_commit="a" * 40,
    ) == []


def test_strict_capture_provenance_rejects_unspecified_capture_and_missing_toolchain(
    tmp_path: Path,
) -> None:
    manifest = _strict_v2_manifest(tmp_path)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["capture"]["kind"] = "unspecified"
    data["environment"]["qcc_version"] = "unreported"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    errors = verify_manifest(tmp_path, manifest, require_capture_provenance=True)
    assert any("capture.kind" in item for item in errors)
    assert any("environment.qcc_version" in item for item in errors)


def test_strict_capture_provenance_rejects_wrong_workflow_url_and_commit(
    tmp_path: Path,
) -> None:
    manifest = _strict_v2_manifest(tmp_path)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["capture"]["workflow"]["run_url"] = "https://github.com/other/repo/actions/runs/12345"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    errors = verify_manifest(
        tmp_path, manifest, require_capture_provenance=True,
        expected_commit="b" * 40,
    )
    assert any("run_url" in item for item in errors)
    assert any("source_commit mismatch" in item for item in errors)


def test_strict_capture_provenance_rejects_legacy_manifest(tmp_path: Path) -> None:
    manifest = _fixture(tmp_path)
    errors = verify_manifest(tmp_path, manifest, require_capture_provenance=True)
    assert any("schema_version must be 2" in item for item in errors)
    assert any("capture must be an object" in item for item in errors)



def test_duplicate_json_keys_are_rejected(tmp_path: Path) -> None:
    manifest = _fixture(tmp_path)
    raw = manifest.read_text(encoding="utf-8")
    raw = raw.replace('"source_commit": "' + "a" * 40 + '"',
                      '"source_commit": "' + "a" * 40 + '", "source_commit": "' + "b" * 40 + '"')
    manifest.write_text(raw, encoding="utf-8")
    errors = verify_manifest(tmp_path, manifest)
    assert any("duplicate JSON object key: 'source_commit'" in item for item in errors)


def test_non_object_manifest_root_fails_closed(tmp_path: Path) -> None:
    manifest = tmp_path / "evidence" / "MANIFEST.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('["not", "an", "object"]', encoding="utf-8")
    assert verify_manifest(tmp_path, manifest) == ["manifest root must be a JSON object"]
