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


def _canonical_v3_fixture(tmp_path: Path) -> Path:
    evidence = tmp_path / "evidence"
    run_dir = evidence / "run_48"
    archive_dir = evidence / "archive"
    run_dir.mkdir(parents=True)
    archive_dir.mkdir(parents=True)

    source_policy = tmp_path / "source_policy.secpol"
    source_policy.write_text("type test_t;\n", encoding="utf-8")
    source_commit = "a" * 40
    capture_date = "2026-12-04T09:49:56Z"
    workflow_url = "https://github.com/owner/repo/actions/runs/47307920248"
    artifacts = []
    for artifact_id in range(1, 8):
        artifacts.append({
            "id": artifact_id,
            "name": f"artifact-{artifact_id}",
            "size_bytes": 1000 + artifact_id,
            "archive_sha256": f"{artifact_id:064x}",
            "created_at": "2026-12-04T09:50:00Z",
            "expires_at": "2027-03-04T09:35:19Z",
            "contains": ["fixture"],
        })

    index = {
        "schema_version": 1,
        "capture_id": "run_48",
        "source_commit": source_commit,
        "capture_date": capture_date,
        "workflow": {
            "run_id": "47307920248",
            "url": workflow_url,
            "job_status": "success",
        },
        "policies_sha256": {"source_policy.secpol": _digest(source_policy)},
        "generated_policies_sha256": {"generated.secpol": "1" * 64},
        "compiled_policies_sha256": {"compiled.secpol.bin": "2" * 64},
        "images_sha256": {"system.ifs": "3" * 64},
        "evidence_logs_sha256": {"run.log": "4" * 64},
        "provenance_manifest": {
            "artifact_id": 1,
            "artifact_sha256": artifacts[0]["archive_sha256"],
            "subject_sha256": "c" * 64,
            "attestation_verification": "verified",
        },
        "oracle_receipt": {
            "artifact_id": 2,
            "artifact_sha256": artifacts[1]["archive_sha256"],
            "subject_sha256": "d" * 64,
            "attestation_verification": "verified",
        },
        "artifacts": artifacts,
    }
    index_path = run_dir / "ARTIFACT_INDEX.json"
    index_path.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")

    old = {
        "source_commit": "b" * 40,
        "capture_date": "2026-11-29T02:34:00Z",
        "images_sha256": {},
        "retained_logs_not_recaptured": {"logs": ["old.log"], "note": "historical"},
    }
    archive_path = archive_dir / "MANIFEST_2026-11-29.json"
    archive_path.write_text(json.dumps(old, indent=2) + "\n", encoding="utf-8")

    pointer = {
        "schema_version": 3,
        "canonical_capture": {
            "capture_id": "run_48",
            "index_path": "run_48/ARTIFACT_INDEX.json",
            "index_sha256": _digest(index_path),
            "source_commit": source_commit,
            "capture_date": capture_date,
            "workflow_run_id": "47307920248",
            "workflow_run_url": workflow_url,
        },
        "provenance_manifest_sha256": "c" * 64,
        "oracle_receipt_sha256": "d" * 64,
        "historical_archive": {
            "path": "archive/MANIFEST_2026-11-29.json",
            "source_commit": old["source_commit"],
            "capture_date": old["capture_date"],
        },
    }
    manifest = evidence / "MANIFEST.json"
    manifest.write_text(json.dumps(pointer, indent=2) + "\n", encoding="utf-8")
    return manifest


def test_canonical_run48_pointer_passes_and_preserves_legacy_archive(tmp_path: Path) -> None:
    manifest = _canonical_v3_fixture(tmp_path)
    assert verify_manifest(tmp_path, manifest) == []


def test_canonical_run48_pointer_detects_index_hash_drift(tmp_path: Path) -> None:
    manifest = _canonical_v3_fixture(tmp_path)
    index = tmp_path / "evidence" / "run_48" / "ARTIFACT_INDEX.json"
    index.write_text(index.read_text(encoding="utf-8") + "tampered", encoding="utf-8")
    assert any("canonical index SHA-256 mismatch" in item for item in verify_manifest(tmp_path, manifest))


def test_canonical_run48_pointer_rejects_missing_historical_archive(tmp_path: Path) -> None:
    manifest = _canonical_v3_fixture(tmp_path)
    (tmp_path / "evidence" / "archive" / "MANIFEST_2026-11-29.json").unlink()
    assert any("historical manifest archive" in item and "missing" in item for item in verify_manifest(tmp_path, manifest))


def test_canonical_run48_pointer_rejects_artifact_receipt_digest_mismatch(tmp_path: Path) -> None:
    manifest = _canonical_v3_fixture(tmp_path)
    index_path = tmp_path / "evidence" / "run_48" / "ARTIFACT_INDEX.json"
    data = json.loads(index_path.read_text(encoding="utf-8"))
    data["provenance_manifest"]["artifact_sha256"] = "f" * 64
    index_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    pointer = json.loads(manifest.read_text(encoding="utf-8"))
    pointer["canonical_capture"]["index_sha256"] = _digest(index_path)
    manifest.write_text(json.dumps(pointer, indent=2) + "\n", encoding="utf-8")
    assert any("archive digest does not match artifact inventory" in item for item in verify_manifest(tmp_path, manifest))


def test_canonical_run48_pointer_checks_expected_commit(tmp_path: Path) -> None:
    manifest = _canonical_v3_fixture(tmp_path)
    errors = verify_manifest(tmp_path, manifest, expected_commit="e" * 40)
    assert any("source_commit mismatch" in item for item in errors)


def test_canonical_run48_pointer_detects_source_policy_hash_drift(tmp_path: Path) -> None:
    manifest = _canonical_v3_fixture(tmp_path)
    (tmp_path / "source_policy.secpol").write_text("tampered policy", encoding="utf-8")
    assert any(
        "canonical index policies_sha256.source_policy.secpol: SHA-256 mismatch" in item
        for item in verify_manifest(tmp_path, manifest)
    )


def test_canonical_capture_pointer_accepts_a_new_run_id(tmp_path: Path) -> None:
    manifest = _canonical_v3_fixture(tmp_path)
    evidence = tmp_path / "evidence"
    old_dir = evidence / "run_48"
    new_dir = evidence / "run_52"
    old_dir.rename(new_dir)

    index_path = new_dir / "ARTIFACT_INDEX.json"
    index_data = json.loads(index_path.read_text(encoding="utf-8"))
    index_data["capture_id"] = "run_52"
    index_path.write_text(json.dumps(index_data, indent=2) + "\n", encoding="utf-8")

    pointer = json.loads(manifest.read_text(encoding="utf-8"))
    pointer["canonical_capture"]["capture_id"] = "run_52"
    pointer["canonical_capture"]["index_path"] = "run_52/ARTIFACT_INDEX.json"
    pointer["canonical_capture"]["index_sha256"] = _digest(index_path)
    manifest.write_text(json.dumps(pointer, indent=2) + "\n", encoding="utf-8")

    assert verify_manifest(tmp_path, manifest) == []
