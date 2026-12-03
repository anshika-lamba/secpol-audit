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
            "main.build": BOOT + "[+script] startup.sh\\n",
            "startup.sh": "svc &\\n",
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
    assert observed["buildfile"].startswith("[search=.:\u0024{MKIFS_PATH}]\\n")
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
