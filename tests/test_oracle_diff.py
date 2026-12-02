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


def test_mkifs_runner_marks_host_mock_as_non_authoritative(tmp_path: Path) -> None:
    """HOST_MOCK: exercise subprocess plumbing without claiming QNX conformance."""
    fake = tmp_path / "mkifs-host-mock"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        "pathlib.Path(sys.argv[-1]).write_bytes(b'HOST_MOCK_ONLY')\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    from secpol_audit.mkifs_conformance import Case

    result = oracle_diff._run_mkifs(
        str(fake),
        Case("HOST-MOCK-01", "mock", "HOST_MOCK", "accepted", body="svc &"),
    )
    assert result["status"] == "pass"
    assert result["output_sha256"]
    # The helper returns only a process result; it cannot create a live receipt.
    assert "classification" not in result


def test_oracle_refuses_empty_policy_corpus(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(oracle_diff, "_resolve", lambda explicit, name: "/unused/tool")
    with pytest.raises(RuntimeError, match="requires at least one .secpol fixture"):
        oracle_diff.run_oracle(
            mkifs_bin="/unused/mkifs",
            secpolcompile_bin="/unused/secpolcompile",
            secpol_corpus=tmp_path,
            output=tmp_path / "receipt.json",
        )
