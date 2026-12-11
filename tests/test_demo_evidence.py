from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from secpol_audit.demo import _read_indexed_log, verify_run53_evidence


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fixture(tmp_path: Path, logs: dict[str, bytes]) -> Path:
    evidence = tmp_path / "evidence"
    (evidence / "run_53").mkdir(parents=True)
    (evidence / "qemu_logs").mkdir()
    (evidence / "blast").mkdir()
    indexed: dict[str, str] = {}
    for rel, data in logs.items():
        path = evidence / ("qemu_logs" / Path(rel) if "/" not in rel else Path(rel))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        indexed[rel] = _sha(data)
    index_bytes = json.dumps({
        "schema_version": 1,
        "capture_id": "run_53",
        "evidence_logs_sha256": indexed,
    }, sort_keys=True).encode()
    (evidence / "run_53/ARTIFACT_INDEX.json").write_bytes(index_bytes)
    (evidence / "MANIFEST.json").write_text(json.dumps({
        "schema_version": 3,
        "canonical_capture": {
            "capture_id": "run_53",
            "index_path": "run_53/ARTIFACT_INDEX.json",
            "index_sha256": _sha(index_bytes),
        },
    }), encoding="utf-8")
    return tmp_path


def _rewrite_index(root: Path, index: dict) -> None:
    evidence = root / "evidence"
    index_path = evidence / "run_53/ARTIFACT_INDEX.json"
    index_bytes = json.dumps(index, sort_keys=True).encode()
    index_path.write_bytes(index_bytes)
    manifest_path = evidence / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["canonical_capture"]["index_sha256"] = _sha(index_bytes)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


def test_run53_rejects_index_path_traversal(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {"M3_engine_fixed.log": b"qemu serial"})
    manifest_path = root / "evidence/MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["canonical_capture"]["index_path"] = "../outside.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="unsafe evidence path"):
        verify_run53_evidence(root)


def test_run53_rejects_windows_drive_index_path(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {"M3_engine_fixed.log": b"qemu serial"})
    manifest_path = root / "evidence/MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["canonical_capture"]["index_path"] = "C:/outside.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="unsafe evidence path"):
        verify_run53_evidence(root)


def test_run53_rejects_windows_backslash_log_path(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {"M3_engine_fixed.log": b"qemu serial"})
    index_path = root / "evidence/run_53/ARTIFACT_INDEX.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["evidence_logs_sha256"] = {r"..\\outside.log": "0" * 64}
    _rewrite_index(root, index)
    total, bad = verify_run53_evidence(root)
    assert total == 1
    assert bad == [r"..\\outside.log"]


def test_run53_rejects_symlinked_log_outside_evidence(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {"M3_engine_fixed.log": b"qemu serial"})
    evidence = root / "evidence"
    log = evidence / "qemu_logs/M3_engine_fixed.log"
    outside = root / "outside.log"
    outside.write_bytes(b"qemu serial")
    log.unlink()
    try:
        log.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this runner")
    index_path = evidence / "run_53/ARTIFACT_INDEX.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["evidence_logs_sha256"]["M3_engine_fixed.log"] = _sha(b"qemu serial")
    _rewrite_index(root, index)
    total, bad = verify_run53_evidence(root)
    assert total == 1
    assert bad == ["M3_engine_fixed.log"]


def test_run53_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {"M3_engine_fixed.log": b"qemu serial"})
    manifest_path = root / "evidence/MANIFEST.json"
    manifest_path.write_text(
        '{"schema_version":3,"schema_version":3,"canonical_capture":{}}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON key"):
        verify_run53_evidence(root)


def test_run53_rejects_non_object_manifest(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {"M3_engine_fixed.log": b"qemu serial"})
    (root / "evidence/MANIFEST.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="must be a JSON object"):
        verify_run53_evidence(root)


def test_run53_verifies_compressed_archival_log_using_original_digest(tmp_path: Path) -> None:
    raw = b"original QNX secpolgenerate capture\\r\\n"
    root = _fixture(tmp_path, {})
    evidence = root / "evidence"
    compressed = evidence / "secpolgen/secpolgen_capture.log.gz"
    compressed.parent.mkdir(parents=True)
    compressed.write_bytes(gzip.compress(raw, mtime=0))
    index_path = evidence / "run_53/ARTIFACT_INDEX.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["evidence_logs_sha256"] = {"secpolgen/secpolgen_capture.log": _sha(raw)}
    _rewrite_index(root, index)

    total, bad = verify_run53_evidence(root)

    assert total == 1
    assert bad == []


def test_run53_rejects_corrupt_compressed_archival_log(tmp_path: Path) -> None:
    raw = b"original QNX secpolgenerate capture\\r\\n"
    root = _fixture(tmp_path, {})
    evidence = root / "evidence"
    compressed = evidence / "secpolgen/secpolgen_capture.log.gz"
    compressed.parent.mkdir(parents=True)
    compressed.write_bytes(b"not a gzip stream")
    index_path = evidence / "run_53/ARTIFACT_INDEX.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["evidence_logs_sha256"] = {"secpolgen/secpolgen_capture.log": _sha(raw)}
    _rewrite_index(root, index)

    total, bad = verify_run53_evidence(root)

    assert total == 1
    assert bad == ["secpolgen/secpolgen_capture.log"]


def test_run53_prefers_archive_when_repository_copy_is_stale(tmp_path: Path) -> None:
    canonical = b"exact original Run 53 capture bytes\\r\\n"
    root = _fixture(tmp_path, {"M3_fixed.log": b"stale historical copy"})
    evidence = root / "evidence"
    index_path = evidence / "run_53/ARTIFACT_INDEX.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["evidence_logs_sha256"] = {"M3_fixed.log": _sha(canonical)}
    _rewrite_index(root, index)

    archive_bytes = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes, mode="w:xz") as archive:
        info = tarfile.TarInfo("M3_fixed.log")
        info.size = len(canonical)
        info.mtime = 0
        archive.addfile(info, io.BytesIO(canonical))
    (evidence / "run_53/indexed-logs.tar.xz").write_bytes(archive_bytes.getvalue())

    total, bad = verify_run53_evidence(root)
    recovered = _read_indexed_log(evidence, "M3_fixed.log", _sha(canonical))

    assert total == 1
    assert bad == []
    assert recovered == canonical


def test_run53_verifies_top_level_and_nested_log_paths(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {
        "M3_engine_fixed.log": b"qemu serial",
        "blast/M0_blast_clean.log": b"blast serial",
    })
    total, bad = verify_run53_evidence(root)
    assert total == 2
    assert bad == []


def test_run53_rejects_empty_expected_log_set(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {})
    with pytest.raises(ValueError, match="no evidence_logs_sha256"):
        verify_run53_evidence(root)


def test_run53_rejects_tampered_index(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {"M3_engine_fixed.log": b"qemu serial"})
    index = root / "evidence/run_53/ARTIFACT_INDEX.json"
    index.write_text(index.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_run53_evidence(root)


def test_run53_reports_missing_or_modified_logs(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {"M3_engine_fixed.log": b"qemu serial"})
    (root / "evidence/qemu_logs/M3_engine_fixed.log").write_bytes(b"modified")
    total, bad = verify_run53_evidence(root)
    assert total == 1
    assert bad == ["M3_engine_fixed.log"]


def test_run53_rejects_path_traversal(tmp_path: Path) -> None:
    root = _fixture(tmp_path, {"M3_engine_fixed.log": b"qemu serial"})
    index_path = root / "evidence/run_53/ARTIFACT_INDEX.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["evidence_logs_sha256"] = {"../outside.log": "0" * 64}
    index_bytes = json.dumps(index, sort_keys=True).encode()
    index_path.write_bytes(index_bytes)
    manifest_path = root / "evidence/MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["canonical_capture"]["index_sha256"] = _sha(index_bytes)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    total, bad = verify_run53_evidence(root)
    assert total == 1
    assert bad == ["../outside.log"]
