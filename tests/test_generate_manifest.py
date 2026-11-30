from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from harness import generate_manifest


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_build_manifest_records_hashes_and_ci_run_identity(tmp_path, monkeypatch):
    evidence = tmp_path / "evidence"
    policies = tmp_path / "policies"
    images = tmp_path / "images"
    (evidence / "blast").mkdir(parents=True)
    policies.mkdir()
    (images / "nested").mkdir(parents=True)

    log = evidence / "blast" / "capture.log"
    policy = policies / "sample.secpol"
    image = images / "nested" / "system.ifs"
    compiled = images / "nested" / "system.secpol.bin"
    log.write_text("kernel event\n", encoding="utf-8")
    policy.write_text("allow settypeid;", encoding="utf-8")
    image.write_bytes(b"ifs-image")
    compiled.write_bytes(b"compiled-policy")

    env = {
        "SECPOL_CAPTURE_KIND": "fresh_qemu",
        "GITHUB_SHA": "a" * 40,
        "GITHUB_REPOSITORY": "owner/repo",
        "GITHUB_RUN_ID": "12345",
        "GITHUB_RUN_ATTEMPT": "2",
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_WORKFLOW": "QNX Live Test",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/main",
        "RUNNER_OS": "Linux",
        "RUNNER_ARCH": "X64",
        "QNX_SDP_BASELINE": "com.qnx.qnx800",
        "QNX_SDP_VERSION": "QNX SDP 8.0 baseline",
        "QNX_TARGET": "/opt/qnx/target/qnx8",
        "QNX_HOST": "/opt/qnx/host/linux/x86_64",
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(generate_manifest, "_cmd_output", lambda command: "tool-version")

    manifest = generate_manifest.build_manifest(
        evidence_dir=evidence,
        policies_dir=policies,
        images_dir=images,
        build_command="make qemu-sentry",
    )

    assert manifest["schema_version"] == 2
    assert manifest["source_commit"] == "a" * 40
    assert manifest["capture_date"] == manifest["capture"]["receipt_generated_at_utc"]
    assert manifest["qnx_sdp_version"] == "QNX SDP 8.0 baseline"
    capture = manifest["capture"]
    assert capture["kind"] == "fresh_qemu"
    assert capture["source_commit"] == "a" * 40
    assert capture["repository"] == "owner/repo"
    assert capture["workflow"]["run_id"] == "12345"
    assert capture["workflow"]["run_attempt"] == "2"
    assert capture["workflow"]["run_url"] == "https://github.com/owner/repo/actions/runs/12345"
    assert capture["runner"] == {"os": "Linux", "architecture": "X64"}
    assert manifest["environment"]["qnx_sdp_baseline"] == "com.qnx.qnx800"
    assert manifest["environment"]["qnx_sdp_version"] == "QNX SDP 8.0 baseline"
    assert manifest["environment"]["qnx_target"] == "/opt/qnx/target/qnx8"
    assert manifest["environment"]["qcc_version"] == "tool-version"
    assert manifest["build_command"] == "make qemu-sentry"
    assert manifest["evidence_logs_sha256"]["blast/capture.log"] == _digest(log)
    assert manifest["policies_sha256"]["sample.secpol"] == _digest(policy)
    assert manifest["images_sha256"]["nested/system.ifs"] == _digest(image)
    assert manifest["compiled_policies_sha256"]["nested/system.secpol.bin"] == _digest(compiled)
    assert "does not authenticate capture origin or time" in manifest["integrity_statement"]


def test_manifest_does_not_infer_qnx_version_or_workflow_identity(tmp_path, monkeypatch):
    for key in (
        "SECPOL_CAPTURE_KIND",
        "GITHUB_SHA",
        "GITHUB_REPOSITORY",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_SERVER_URL",
        "GITHUB_WORKFLOW",
        "GITHUB_EVENT_NAME",
        "GITHUB_REF",
        "RUNNER_OS",
        "RUNNER_ARCH",
        "QNX_SDP_BASELINE",
        "QNX_SDP_VERSION",
        "QNX_TARGET",
        "QNX_HOST",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(generate_manifest, "_cmd_output", lambda command: "git-or-tool-output")

    evidence = tmp_path / "empty-evidence"
    policies = tmp_path / "empty-policies"
    images = tmp_path / "empty-images"
    evidence.mkdir()
    policies.mkdir()
    images.mkdir()
    manifest = generate_manifest.build_manifest(
        evidence_dir=evidence,
        policies_dir=policies,
        images_dir=images,
    )

    assert manifest["capture"]["kind"] == "unspecified"
    assert manifest["capture"]["source_commit"] == "git-or-tool-output"
    assert manifest["capture"]["workflow"]["run_url"] is None
    assert manifest["environment"]["qnx_sdp_version"] == "unreported"
    assert manifest["environment"]["qnx_target"] is None
    assert manifest["images_sha256"] == {}
    assert manifest["evidence_logs_sha256"] == {}


def test_manifest_is_valid_json_when_written(tmp_path, monkeypatch):
    output = tmp_path / "receipt" / "PROVENANCE_MANIFEST.json"
    monkeypatch.setattr(generate_manifest, "build_manifest", lambda **kwargs: {"schema_version": 2})

    assert generate_manifest.main(["--out", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8")) == {"schema_version": 2}



@pytest.mark.parametrize(
    ("root_name", "artifact_name", "contents"),
    (
        ("evidence", "external.log", "not captured here"),
        ("policies", "external.secpol", "type external_t;"),
        ("images", "external.ifs", b"external image"),
    ),
)
def test_manifest_rejects_symlinked_artifacts_outside_input_roots(
    tmp_path, monkeypatch, root_name, artifact_name, contents
):
    roots = {
        name: tmp_path / name for name in ("evidence", "policies", "images")
    }
    for root in roots.values():
        root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    external = outside / artifact_name
    if isinstance(contents, bytes):
        external.write_bytes(contents)
    else:
        external.write_text(contents, encoding="utf-8")
    link = roots[root_name] / artifact_name
    try:
        link.symlink_to(external)
    except OSError as exc:
        pytest.skip(f"symlink creation is unavailable: {exc}")

    monkeypatch.setattr(generate_manifest, "_cmd_output", lambda command: "tool-version")
    with pytest.raises(ValueError, match="Refusing symlink"):
        generate_manifest.build_manifest(
            evidence_dir=roots["evidence"],
            policies_dir=roots["policies"],
            images_dir=roots["images"],
        )

def test_manifest_rejects_symlinked_input_directory(tmp_path, monkeypatch):
    real_evidence = tmp_path / "real-evidence"
    real_evidence.mkdir()
    (real_evidence / "capture.log").write_text("capture", encoding="utf-8")
    linked_evidence = tmp_path / "evidence-link"
    try:
        linked_evidence.symlink_to(real_evidence, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlink creation is unavailable: {exc}")

    monkeypatch.setattr(generate_manifest, "_cmd_output", lambda command: "tool-version")
    with pytest.raises(ValueError, match="symlinked provenance input directory"):
        generate_manifest.build_manifest(
            evidence_dir=linked_evidence,
            policies_dir=tmp_path / "missing-policies",
            images_dir=tmp_path / "missing-images",
        )


@pytest.mark.parametrize("missing_root", ("evidence", "policies", "images"))
def test_manifest_rejects_missing_input_directory(tmp_path, monkeypatch, missing_root):
    roots = {name: tmp_path / name for name in ("evidence", "policies", "images")}
    for name, root in roots.items():
        if name != missing_root:
            root.mkdir()
    monkeypatch.setattr(generate_manifest, "_cmd_output", lambda command: "tool-version")
    with pytest.raises(FileNotFoundError, match="Missing provenance input directory"):
        generate_manifest.build_manifest(
            evidence_dir=roots["evidence"],
            policies_dir=roots["policies"],
            images_dir=roots["images"],
        )


@pytest.mark.parametrize("not_directory", ("evidence", "policies", "images"))
def test_manifest_rejects_non_directory_input_path(tmp_path, monkeypatch, not_directory):
    roots = {name: tmp_path / name for name in ("evidence", "policies", "images")}
    for name, root in roots.items():
        if name == not_directory:
            root.write_text("not a directory", encoding="utf-8")
        else:
            root.mkdir()
    monkeypatch.setattr(generate_manifest, "_cmd_output", lambda command: "tool-version")
    with pytest.raises(ValueError, match="not a directory"):
        generate_manifest.build_manifest(
            evidence_dir=roots["evidence"],
            policies_dir=roots["policies"],
            images_dir=roots["images"],
        )
