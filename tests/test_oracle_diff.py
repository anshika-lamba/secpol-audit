"""Unit tests for the oracle runner's fail-closed boundary.

All tests here are HOST_STATIC/HOST_MOCK. They do not produce QNX evidence.
"""
from pathlib import Path

import pytest

from secpol_audit import oracle_diff


def test_missing_real_qnx_tools_fails_without_receipt(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(oracle_diff, "_resolve", lambda explicit, name: None)
    output = tmp_path / "oracle.json"
    with pytest.raises(RuntimeError, match="QNX_8_0_LIVE_ORACLE unavailable"):
        oracle_diff.run_oracle(
            mkifs_bin=None,
            secpolcompile_bin=None,
            secpol_corpus=tmp_path,
            output=output,
        )
    assert not output.exists()


def test_mkifs_runner_marks_host_mock_as_non_authoritative(tmp_path: Path, monkeypatch) -> None:
    """HOST_MOCK: exercise subprocess plumbing without claiming QNX conformance."""
    from types import SimpleNamespace
    from secpol_audit.mkifs_conformance import Case

    def fake_run(command, **kwargs):
        Path(command[-1]).write_bytes(b"HOST_MOCK_ONLY")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(oracle_diff.subprocess, "run", fake_run)
    result = oracle_diff._run_mkifs(
        "HOST_MOCK_mkifs",
        Case("HOST-MOCK-01", "mock", "HOST_MOCK", "accepted", body="svc &"),
    )
    assert result["status"] == "pass"
    assert result["output_sha256"]
    # The helper returns only a process result; it cannot create a live receipt.
    assert "classification" not in result


def test_external_script_cases_add_current_directory_to_mkifs_search(tmp_path: Path, monkeypatch) -> None:
    """HOST_MOCK: verify staging and buildfile search directive, not QNX behavior."""
    from types import SimpleNamespace
    from secpol_audit.mkifs_conformance import Case, BOOT

    case = Case(
        "HOST-MOCK-FILE-01",
        "external script",
        "HOST_MOCK",
        "accepted",
        files={
            "main.build": BOOT + "[+script] startup.sh\n",
            "startup.sh": "svc &\n",
        },
    )
    observed: dict[str, object] = {}

    def fake_run(command, **kwargs):
        buildfile = Path(command[-2])
        observed["buildfile"] = buildfile.read_text(encoding="utf-8")
        observed["cwd"] = Path(kwargs["cwd"])
        observed["script_exists"] = (Path(kwargs["cwd"]) / "startup.sh").is_file()
        Path(command[-1]).write_bytes(b"HOST_MOCK_ONLY")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(oracle_diff.subprocess, "run", fake_run)
    result = oracle_diff._run_mkifs("HOST_MOCK_mkifs", case)

    assert result["status"] == "pass"
    assert observed["buildfile"].startswith("[search=.:\u0024{MKIFS_PATH}]\n")
    assert observed["script_exists"] is True
    assert observed["cwd"] is not None


def test_oracle_refuses_empty_policy_corpus(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(oracle_diff, "_resolve", lambda explicit, name: "/unused/tool")
    with pytest.raises(RuntimeError, match="requires at least one .secpol fixture"):
        oracle_diff.run_oracle(
            mkifs_bin="/unused/mkifs",
            secpolcompile_bin="/unused/secpolcompile",
            secpol_corpus=tmp_path,
            output=tmp_path / "oracle.json",
        )


def test_target_architecture_comes_from_qnx_target(monkeypatch) -> None:
    monkeypatch.setenv("QNX_TARGET", "/opt/qnx/target/qnx8/x86_64")
    assert oracle_diff._target_architecture() == ("x86_64", "QNX_TARGET")


def test_unknown_target_architecture_is_not_guessed(monkeypatch) -> None:
    monkeypatch.setenv("QNX_TARGET", "/opt/qnx/target/qnx8/unknown")
    assert oracle_diff._target_architecture() == (
        "UNREPORTED",
        "UNRECOGNIZED_QNX_TARGET_BASENAME:unknown",
    )


def test_missing_qnx_target_is_unreported(monkeypatch) -> None:
    monkeypatch.delenv("QNX_TARGET", raising=False)
    assert oracle_diff._target_architecture() == (
        "UNREPORTED",
        "QNX_TARGET_NOT_SET",
    )


def test_tool_metadata_uses_binary_hash_not_usage_as_version(tmp_path: Path) -> None:
    binary = tmp_path / "qnx-tool"
    binary.write_bytes(b"deterministic test binary")
    metadata = oracle_diff._tool_metadata(str(binary))
    assert metadata["sha256"] == oracle_diff._sha256(binary)
    assert metadata["version"] == "NOT_EXPOSED_BY_SUPPORTED_CLI_PROBE"
    assert metadata["version_probe"] == "NOT_ATTEMPTED"
