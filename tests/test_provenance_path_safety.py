"""Regression tests for safe artifact resolution in Build Witness verification."""

import hashlib

from secpol_audit.provenance import BuildWitnessChain


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_verify_chain_rejects_parent_traversal_artifact_label(tmp_path):
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"outside")
    chain = BuildWitnessChain(chain_id="path-traversal")
    chain.artifacts_sha256["../outside.bin"] = _digest(outside)

    ok, errors = chain.verify_chain(base_dir=tmp_path / "evidence")

    assert not ok
    assert any("Unsafe artifact path label" in error for error in errors)


def test_verify_chain_rejects_absolute_artifact_label(tmp_path):
    artifact = tmp_path / "outside.bin"
    artifact.write_bytes(b"outside")
    chain = BuildWitnessChain(chain_id="absolute-path")
    chain.artifacts_sha256[str(artifact)] = _digest(artifact)

    ok, errors = chain.verify_chain(base_dir=tmp_path)

    assert not ok
    assert any("Unsafe artifact path label" in error for error in errors)


def test_verify_chain_rejects_symlinked_artifact(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"outside")
    link = evidence / "capture.bin"
    try:
        link.symlink_to(outside)
    except OSError as exc:
        import pytest
        pytest.skip(f"symlink creation is unavailable: {exc}")
    chain = BuildWitnessChain(chain_id="symlink")
    chain.artifacts_sha256["capture.bin"] = _digest(outside)

    ok, errors = chain.verify_chain(base_dir=evidence)

    assert not ok
    assert any("Refusing symlinked artifact path" in error for error in errors)


def test_verify_chain_rejects_symlinked_parent_directory(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    artifact = outside / "capture.bin"
    artifact.write_bytes(b"outside")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "linked").symlink_to(outside, target_is_directory=True)
    chain = BuildWitnessChain(chain_id="symlink-parent")
    chain.artifacts_sha256["linked/capture.bin"] = _digest(artifact)

    ok, errors = chain.verify_chain(base_dir=evidence)

    assert not ok
    assert any("Refusing symlinked artifact path" in error for error in errors)


def test_verify_chain_accepts_regular_in_tree_artifact(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    artifact = evidence / "capture.bin"
    artifact.write_bytes(b"capture")
    chain = BuildWitnessChain(chain_id="regular")
    chain.record_artifact("capture.bin", artifact)

    ok, errors = chain.verify_chain(base_dir=evidence)

    assert ok
    assert errors == []



def _build_witness_with_labels(root, *, secpol="policy.secpol", ifs="build.ifs", manifest="expected.json", log="capture.log"):
    from secpol_audit.provenance import build_e2e_policy_witness

    return build_e2e_policy_witness(
        root,
        chain_id="input-boundary",
        secpol_rel=secpol,
        ifs_rel=ifs,
        manifest_rel=manifest,
        log_rel=log,
    )


def test_build_e2e_witness_rejects_parent_traversal_before_reading(tmp_path):
    import pytest

    root = tmp_path / "repo"
    root.mkdir()
    with pytest.raises(ValueError, match="Unsafe witness input path"):
        _build_witness_with_labels(root, secpol="../outside.secpol")


def test_build_e2e_witness_rejects_absolute_input_path(tmp_path):
    import pytest

    root = tmp_path / "repo"
    root.mkdir()
    for name in ("policy.secpol", "build.ifs", "expected.json"):
        (root / name).write_text("placeholder", encoding="utf-8")
    with pytest.raises(ValueError, match="Unsafe witness input path"):
        _build_witness_with_labels(root, log=str(tmp_path / "capture.log"))


def test_build_e2e_witness_rejects_windows_drive_input_on_posix(tmp_path):
    import pytest

    root = tmp_path / "repo"
    root.mkdir()
    for name in ("policy.secpol", "build.ifs"):
        (root / name).write_text("placeholder", encoding="utf-8")
    with pytest.raises(ValueError, match="Unsafe witness input path"):
        _build_witness_with_labels(root, manifest="C:/outside/expected.json")


def test_build_e2e_witness_rejects_symlinked_input(tmp_path):
    import pytest

    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.secpol"
    outside.write_text("outside", encoding="utf-8")
    (root / "policy.secpol").symlink_to(outside)
    with pytest.raises(ValueError, match="Refusing symlinked witness input"):
        _build_witness_with_labels(root)


def test_build_e2e_witness_rejects_symlinked_repository_root(tmp_path):
    import pytest

    real_root = tmp_path / "real-repo"
    real_root.mkdir()
    link_root = tmp_path / "repo-link"
    link_root.symlink_to(real_root, target_is_directory=True)
    with pytest.raises(ValueError, match="symlinked repository root"):
        _build_witness_with_labels(link_root)
