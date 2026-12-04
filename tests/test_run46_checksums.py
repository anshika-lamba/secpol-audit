from __future__ import annotations

import hashlib
from pathlib import Path

from scripts.verify_run46_checksums import verify_checksums


def _fixture(tmp_path: Path) -> Path:
    evidence = tmp_path / "evidence" / "run_46"
    evidence.mkdir(parents=True)
    payload = evidence / "capture.log"
    payload.write_text("QNX boot complete\n", encoding="utf-8")
    digest = hashlib.sha256(payload.read_bytes()).hexdigest()
    inventory = evidence / "SHA256SUMS.txt"
    inventory.write_text(f"{digest}  capture.log\n", encoding="utf-8")
    return inventory


def test_valid_inventory_passes(tmp_path: Path) -> None:
    inventory = _fixture(tmp_path)
    assert verify_checksums(tmp_path, inventory) == ["verified 1 complete Run 46 evidence inventory entries"]


def test_tampered_file_fails(tmp_path: Path) -> None:
    inventory = _fixture(tmp_path)
    (inventory.parent / "capture.log").write_text("tampered", encoding="utf-8")
    assert any("SHA-256 mismatch" in item for item in verify_checksums(tmp_path, inventory))


def test_missing_file_fails(tmp_path: Path) -> None:
    inventory = _fixture(tmp_path)
    (inventory.parent / "capture.log").unlink()
    assert any("missing or escaping file" in item for item in verify_checksums(tmp_path, inventory))


def test_duplicate_paths_fail(tmp_path: Path) -> None:
    inventory = _fixture(tmp_path)
    line = inventory.read_text(encoding="utf-8")
    inventory.write_text(line + line, encoding="utf-8")
    assert any("duplicate inventory path" in item for item in verify_checksums(tmp_path, inventory))


def test_path_traversal_fails(tmp_path: Path) -> None:
    inventory = _fixture(tmp_path)
    digest = "0" * 64
    inventory.write_text(f"{digest}  ../../outside.log\n", encoding="utf-8")
    assert any("unsafe inventory path" in item for item in verify_checksums(tmp_path, inventory))


def test_malformed_line_fails(tmp_path: Path) -> None:
    inventory = _fixture(tmp_path)
    inventory.write_text("not a checksum line\n", encoding="utf-8")
    assert any("expected '<sha256>" in item for item in verify_checksums(tmp_path, inventory))


def test_unlisted_file_fails(tmp_path: Path) -> None:
    inventory = _fixture(tmp_path)
    (inventory.parent / "extra.log").write_text("not inventoried", encoding="utf-8")
    assert any("unlisted evidence file" in item for item in verify_checksums(tmp_path, inventory))


def test_unlisted_symlink_fails(tmp_path: Path) -> None:
    inventory = _fixture(tmp_path)
    target = inventory.parent / "capture.log"
    link = inventory.parent / "alias.log"
    link.symlink_to(target)
    assert any("untrusted symlink" in item for item in verify_checksums(tmp_path, inventory))
