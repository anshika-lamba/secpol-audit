"""Regression tests for `harness/run_qemu.sh` using a fake `qemu-system-x86_64` in PATH."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parent.parent
RUN_QEMU = REPO_ROOT / "harness" / "run_qemu.sh"


def _run_fake_qemu(
    tmp_path: Path,
    *,
    qemu_script: str,
    timeout_sec: str = "2",
    extra_args: list[str] | None = None,
    fake_tee_fail: bool = False,
    emit_guest_uname: bool = True,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)

    qemu_bin = bin_dir / "qemu-system-x86_64"
    guest_stamp = (
        "printf '=== QNX_GUEST_UNAME_BEGIN ===\\nQNX Neutrino 8.0 x86_64 test\\n"
        "=== QNX_GUEST_UNAME_END ===\\n'" + "\n"
        if emit_guest_uname
        else ""
    )
    qemu_bin.write_text(
        f"#!/usr/bin/env bash\n{guest_stamp}{qemu_script}\n",
        encoding="utf-8",
    )
    qemu_bin.chmod(0o755)

    if fake_tee_fail:
        tee_bin = bin_dir / "tee"
        tee_bin.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
        tee_bin.chmod(0o755)

    ifs_img = tmp_path / "test.ifs"
    ifs_img.write_bytes(b"IFS")
    out_log = tmp_path / "serial.log"

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["QNX_SDP_VERSION"] = "TEST-QNX-SDP-8.0"

    cmd = ["bash", str(RUN_QEMU)]
    if extra_args:
        cmd.extend(extra_args)
    cmd.extend([str(ifs_img), str(out_log), timeout_sec])

    res = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    return res, out_log


# Positive 1: emits marker + required stats, exits 0
def test_pos_1_clean_exit_with_post_marker(tmp_path: Path) -> None:
    res, log = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "BOOT\\r\\n=== SECPOL_AUDIT_DONE ===\\r\\nSECPOLEV_STATS: ok=5 denied=0 dropped=0\\r\\n"\nexit 0',
        extra_args=["--require-post-marker", "SECPOLEV_STATS:"],
    )
    assert res.returncode == 0
    text = log.read_text(encoding="utf-8")
    assert "=== SECPOL_AUDIT_BUILD_STAMP_BEGIN ===" in text
    assert "QNX_SDP_BASELINE=TEST-QNX-SDP-8.0" in text
    assert "=== QNX_GUEST_UNAME_BEGIN ===" in text
    assert "QNX Neutrino 8.0 x86_64 test" in text
    assert "=== QNX_GUEST_UNAME_END ===" in text
    assert "HOST_UNAME=" in text
    assert "SECPOLCOMPILE_VERSION=NO_DOCUMENTED_VERSION_SWITCH" in text
    assert "=== SECPOL_AUDIT_DONE ===" in text
    assert "SECPOLEV_STATS: ok=5 denied=0 dropped=0" in text


# Positive 2: emits marker + stats, idles until timeout (124) -> succeeds
def test_pos_2_idle_timeout_after_post_marker_succeeds(tmp_path: Path) -> None:
    res, log = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "BOOT\\r\\n=== SECPOL_AUDIT_DONE ===\\r\\nSECPOLEV_STATS: ok=2 denied=0 dropped=0\\r\\n"\nsleep 5',
        timeout_sec="1",
        extra_args=["--require-post-marker", "SECPOLEV_STATS:"],
    )
    assert res.returncode == 0
    assert "SECPOLEV_STATS: ok=2 denied=0 dropped=0" in log.read_text(encoding="utf-8")


# Positive 3: complete output after marker is retained
def test_pos_3_post_marker_output_retained(tmp_path: Path) -> None:
    res, log = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "=== SECPOL_AUDIT_DONE ===\\nPOST_LINE_1\\nSECPOLEV_STATS: ok=1 denied=0 dropped=0\\nPOST_LINE_2\\n"\nexit 0',
    )
    assert res.returncode == 0
    text = log.read_text(encoding="utf-8")
    assert "POST_LINE_1" in text
    assert "POST_LINE_2" in text


# Positive 4: existing invocation without --require-post-marker remains compatible
def test_pos_4_compat_without_post_marker(tmp_path: Path) -> None:
    res, log = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "=== SECPOL_AUDIT_DONE ===\\r\\n"\nexit 0',
    )
    assert res.returncode == 0
    assert "=== SECPOL_AUDIT_DONE ===" in log.read_text(encoding="utf-8")


# Negative 5: timeout before completion marker -> fails (124)
def test_neg_5_timeout_before_marker_fails(tmp_path: Path) -> None:
    res, log = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "BOOTING...\\n"\nsleep 5',
        timeout_sec="1",
    )
    assert res.returncode == 124
    assert "=== SECPOL_AUDIT_DONE ===" not in log.read_text(encoding="utf-8")


# Negative 6: prints marker but omits required post-marker record -> fails (1)
def test_neg_6_missing_required_post_marker_fails(tmp_path: Path) -> None:
    res, _ = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "=== SECPOL_AUDIT_DONE ===\\n"\nexit 0',
        extra_args=["--require-post-marker", "SECPOLEV_STATS:"],
    )
    assert res.returncode == 1


# Negative 7: prints marker and stats, then exits nonzero (e.g. crash rc=139) -> fails
def test_neg_7_nonzero_qemu_exit_after_marker_fails(tmp_path: Path) -> None:
    res, _ = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "=== SECPOL_AUDIT_DONE ===\\nSECPOLEV_STATS: ok=1 denied=0 dropped=0\\n"\nexit 139',
        extra_args=["--require-post-marker", "SECPOLEV_STATS:"],
    )
    assert res.returncode == 139


# Negative 8: logging pipeline (tee) fails -> fails
def test_neg_8_logging_pipeline_failure_fails(tmp_path: Path) -> None:
    res, _ = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "=== SECPOL_AUDIT_DONE ===\\n"\nexit 0',
        fake_tee_fail=True,
    )
    assert res.returncode != 0


# Negative 9: truncated/incomplete output (marker missing on clean exit) -> fails
def test_neg_9_truncated_output_fails(tmp_path: Path) -> None:
    res, _ = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "=== SECPOL_AUDIT_"\nexit 0',
    )
    assert res.returncode == 1


# Negative 10: required terminal record appears BEFORE rather than AFTER completion marker -> fails
def test_neg_10_post_marker_before_done_fails(tmp_path: Path) -> None:
    res, _ = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "SECPOLEV_STATS: ok=1 denied=0 dropped=0\\n=== SECPOL_AUDIT_DONE ===\\n"\nexit 0',
        extra_args=["--require-post-marker", "SECPOLEV_STATS:"],
    )
    assert res.returncode == 1


# Negative 11: natural QEMU exit 124 after valid marker & stats -> MUST fail (not a timeout)
def test_neg_11_natural_qemu_exit_124_after_valid_stats_fails(tmp_path: Path) -> None:
    res, _ = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "=== SECPOL_AUDIT_DONE ===\\r\\nSECPOLEV_STATS: ok=5 denied=0 dropped=0\\r\\n"\nexit 124',
        timeout_sec="5",
        extra_args=["--require-post-marker", "SECPOLEV_STATS:"],
    )
    assert res.returncode == 124


# Negative 12: incomplete or malformed SECPOLEV_STATS records -> MUST fail
def test_neg_12_incomplete_or_malformed_secpolev_stats_fails(tmp_path: Path) -> None:
    bad_records = [
        "SECPOLEV_STATS:",
        "SECPOLEV_STATS: ok=327 denied=",
        "SECPOLEV_STATS: ok=1 denied=0",
        "SECPOLEV_STATS: ok=abc denied=0 dropped=0",
    ]
    for idx, rec in enumerate(bad_records):
        sub = tmp_path / f"case_{idx}"
        sub.mkdir()
        res, _ = _run_fake_qemu(
            sub,
            qemu_script=f'printf "=== SECPOL_AUDIT_DONE ===\\r\\n{rec}\\r\\n"\nexit 0',
            extra_args=["--require-post-marker", "SECPOLEV_STATS:"],
        )
        assert res.returncode == 1, f"Expected failure for malformed stats: {rec!r}"


def test_makefile_loops_propagate_run_qemu_failure() -> None:
    makefile_text = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    run_lines = [ln for ln in makefile_text.splitlines() if "bash harness/run_qemu.sh" in ln]
    assert len(run_lines) >= 4
    # Every loop invocation (lines with $$m) must propagate failure via || exit $$?
    loop_lines = [ln for ln in run_lines if "$$m" in ln]
    assert len(loop_lines) == 4
    for ln in loop_lines:
        assert "|| exit $$?" in ln, f"Missing failure propagation in Makefile line: {ln}"


# Invalid timeout values must fail before starting QEMU; GNU timeout's 0 means unbounded.
def test_invalid_timeout_values_fail_before_qemu_starts(tmp_path: Path) -> None:
    for idx, value in enumerate(("0", "00000", "-1", "abc", "1.5", "86401", "999999999999999999999")):
        case = tmp_path / f"invalid_{idx}"
        case.mkdir()
        res, _ = _run_fake_qemu(
            case,
            qemu_script='echo SHOULD_NOT_RUN >&2; exit 99',
            timeout_sec=value,
        )
        assert res.returncode == 2, f"Expected argument error for timeout {value!r}: {res.stderr}"
        assert "timeout_seconds must be an integer from 1 to 86400" in res.stderr
        assert "SHOULD_NOT_RUN" not in res.stderr


def test_valid_timeout_boundary_values_are_accepted(tmp_path: Path) -> None:
    for idx, value in enumerate(("1", "86400")):
        case = tmp_path / f"valid_{idx}"
        case.mkdir()
        res, log = _run_fake_qemu(
            case,
            qemu_script='printf "=== SECPOL_AUDIT_DONE ===\\n"; exit 0',
            timeout_sec=value,
        )
        assert res.returncode == 0
        assert "=== SECPOL_AUDIT_DONE ===" in log.read_text(encoding="utf-8")


def test_qnx_ifs_templates_emit_guest_uname_build_stamp() -> None:
    templates = (
        "qnx_demo/build.ifs.in",
        "qnx_demo/build_sentry.ifs.in",
        "qnx_demo/build_blast.ifs.in",
        "qnx_demo/build_adas_blast.ifs.in",
        "qnx_demo/build_prudence_policy.ifs.in",
        "qnx_demo/secpolgen_capture.ifs",
        "qnx_demo/mutants/M2_untyped_server.ifs",
        "codelab/starter/resmgr_demo.ifs.in",
    )
    for relative in templates:
        content = (REPO_ROOT / relative).read_text(encoding="utf-8")
        assert 'display_msg "=== QNX_GUEST_UNAME_BEGIN ==="' in content, relative
        assert "uname -a" in content, relative
        assert 'display_msg "=== QNX_GUEST_UNAME_END ==="' in content, relative
        assert "/proc/boot/toybox=${QNX_TARGET}/x86_64/usr/bin/toybox" in content, relative
        assert "[type=link] /proc/boot/uname=toybox" in content, relative


def test_qemu_log_fails_when_guest_uname_stamp_is_missing(tmp_path: Path) -> None:
    res, log = _run_fake_qemu(
        tmp_path,
        qemu_script='printf "=== SECPOL_AUDIT_DONE ===\\n"; exit 0',
        emit_guest_uname=False,
    )
    assert res.returncode == 1
    assert "QNX guest uname stamp missing or empty" in res.stderr
    assert "=== SECPOL_AUDIT_DONE ===" in log.read_text(encoding="utf-8")
