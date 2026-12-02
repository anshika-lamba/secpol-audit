"""Regression tests for provenance coverage of generated QNX remediation artifacts."""

from __future__ import annotations

import hashlib
from pathlib import Path

from harness.generate_manifest import build_manifest


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_manifest_covers_engine_fixed_log_and_generated_policy(tmp_path: Path, monkeypatch) -> None:
    evidence = tmp_path / "evidence"
    policies = tmp_path / "source-policies"
    images = tmp_path / "build"
    evidence.mkdir()
    policies.mkdir()
    images.mkdir()

    log = evidence / "M3_engine_fixed.log"
    log.write_bytes(b"QNX serial capture bytes\r\n")
    source_policy = policies / "M3_2hop_escalate.secpol"
    source_policy.write_text("source policy\n", encoding="utf-8")
    generated_policy = images / "M3_engine_fixed.secpol"
    generated_policy.write_text("generated policy\n", encoding="utf-8")
    image = images / "M3_engine_fixed.ifs"
    image.write_bytes(b"ifs-image")
    compiled_policy = images / "M3_engine_fixed.secpol.bin"
    compiled_policy.write_bytes(b"compiled-policy")

    monkeypatch.setenv("GITHUB_REPOSITORY", "anshika-lamba/secpol-audit")
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    monkeypatch.setenv("GITHUB_RUN_ID", "123456")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    monkeypatch.setenv("RUNNER_OS", "Linux")
    monkeypatch.setenv("RUNNER_ARCH", "X64")

    manifest = build_manifest(
        evidence_dir=evidence,
        policies_dir=policies,
        images_dir=images,
        build_command="make qemu-m3-engine-fixed",
    )

    assert manifest["evidence_logs_sha256"]["M3_engine_fixed.log"] == _sha(log)
    assert manifest["generated_policies_sha256"]["M3_engine_fixed.secpol"] == _sha(generated_policy)
    assert manifest["images_sha256"]["M3_engine_fixed.ifs"] == _sha(image)
    assert manifest["compiled_policies_sha256"]["M3_engine_fixed.secpol.bin"] == _sha(compiled_policy)
