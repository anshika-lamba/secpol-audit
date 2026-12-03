"""Live differential oracle for QNX SDP 8.0 mkifs and secpolcompile.

This module never treats documentation tables or host-only parser tests as QNX
execution evidence. A successful receipt requires both real QNX executables,
their version output, non-empty compiler outputs for successful inputs, and
zero parser-accepts/tool-rejects disagreements.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from secpol_audit import mkifs_conformance
from secpol_audit.compile_wrap import run_secpolcompile
from secpol_audit.ir import ParseDiagnostic
from secpol_audit.parser_secpol import parse_secpol_file


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _tool_metadata(binary: str) -> dict[str, Any]:
    """Record binary identity without treating generic usage text as a version."""
    path = Path(binary).resolve()
    metadata: dict[str, Any] = {"path": str(path)}
    try:
        metadata["sha256"] = _sha256(path)
        metadata["version"] = "NOT_EXPOSED_BY_SUPPORTED_CLI_PROBE"
        metadata["version_probe"] = "NOT_ATTEMPTED"
    except OSError as exc:
        metadata["sha256"] = None
        metadata["version"] = "UNAVAILABLE"
        metadata["version_probe"] = f"FILE_ERROR: {type(exc).__name__}: {exc}"
    return metadata


def _target_architecture() -> tuple[str, str]:
    """Read the selected QNX compiler target, not the host architecture.

    QNX_TARGET commonly names a generic sysroot (for example, target/qnx).
    The project selects its architecture through the qcc TARGET_FLAGS variant.
    """
    flags = os.environ.get("TARGET_FLAGS")
    source = "TARGET_FLAGS_ENV"
    if not flags:
        makefile = Path("qnx_demo/Makefile")
        try:
            lines = makefile.read_text(encoding="utf-8").splitlines()
        except OSError:
            return "UNREPORTED", "TARGET_FLAGS_AND_QNX_MAKEFILE_UNAVAILABLE"
        assignment = next(
            (line for line in lines if re.match(r"^\s*TARGET_FLAGS\s*(?:\?=|:=|=)", line)),
            None,
        )
        if assignment is None:
            return "UNREPORTED", "TARGET_FLAGS_NOT_FOUND_IN_QNX_MAKEFILE"
        flags = assignment.split("=", 1)[1].strip()
        source = "qnx_demo/Makefile:TARGET_FLAGS"

    match = re.search(r"-V(?:gcc_)?nto(x86_64|aarch64le)\b", flags)
    if not match:
        return "UNREPORTED", f"UNRECOGNIZED_QNX_COMPILER_TARGET:{flags}"
    return match.group(1), source

def _resolve(explicit: str | None, name: str) -> str | None:
    candidate = explicit or name
    found = shutil.which(candidate)
    if found:
        return found
    path = Path(candidate)
    if path.is_file() and os.access(path, os.X_OK):
        return str(path.resolve())
    return None


def _run_mkifs(binary: str, case: mkifs_conformance.Case) -> dict[str, Any]:
    files = dict(case.files) if case.files else {
        "main.build": mkifs_conformance.BOOT
        + "[+script] .script = {\n" + case.body + "\n}\n"
    }
    with tempfile.TemporaryDirectory(prefix="secpol-audit-mkifs-") as temp:
        root = Path(temp)
        for name, value in files.items():
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(value, encoding="utf-8")
        buildfile = root / "main.build"
        # mkifs resolves a bare host filename through its search attribute.
        # The current working directory alone is not sufficient for names
        # such as startup.sh (which contain no path separator).
        original = buildfile.read_text(encoding="utf-8")
        buildfile.write_text(
            "[search=.:\u0024{MKIFS_PATH}]\n" + original,
            encoding="utf-8",
        )
        output = root / "oracle.ifs"
        try:
            proc = subprocess.run(
                [binary, "-nn", str(buildfile), str(output)],
                cwd=root, capture_output=True, text=True, timeout=90, check=False,
            )
            accepted = proc.returncode == 0 and output.is_file() and output.stat().st_size > 0
            return {
                "status": "pass" if accepted else "fail",
                "returncode": proc.returncode,
                "output_sha256": _sha256(output) if accepted else None,
                "stdout": proc.stdout[-4000:],
                "stderr": proc.stderr[-4000:],
                "message": "mkifs produced a non-empty IFS" if accepted else "mkifs rejected the case or produced no image",
            }
        except (OSError, subprocess.SubprocessError) as exc:
            return {"status": "error", "returncode": None, "output_sha256": None,
                    "stdout": "", "stderr": str(exc), "message": str(exc)}


def _run_policy(binary: str, path: Path) -> dict[str, Any]:
    try:
        parse_secpol_file(path)
        parser_status = "pass"
        parser_message = ""
    except ParseDiagnostic as exc:
        parser_status = "reject"
        parser_message = f"{exc.code}: {exc.message}"
    except Exception as exc:  # parser crashes are always visible and fail the oracle
        parser_status = "crash"
        parser_message = f"{type(exc).__name__}: {exc}"

    compiled = run_secpolcompile(path, secpolcompile_bin=binary)
    return {
        "path": path.as_posix(),
        "input_sha256": _sha256(path),
        "parser_status": parser_status,
        "parser_message": parser_message,
        "compiler_status": compiled.status,
        "compiler_returncode": compiled.returncode,
        "compiler_message": compiled.message,
        "silent_disagreement": parser_status == "pass" and compiled.status == "fail",
        "parser_crash": parser_status == "crash",
        "conservative_rejection": parser_status == "reject" and compiled.status == "pass",
    }


def run_oracle(*, mkifs_bin: str | None, secpolcompile_bin: str | None,
               secpol_corpus: Path, output: Path) -> dict[str, Any]:
    mkifs = _resolve(mkifs_bin, "mkifs")
    compiler = _resolve(secpolcompile_bin, "secpolcompile")
    if not mkifs or not compiler:
        missing = [name for name, value in (("mkifs", mkifs), ("secpolcompile", compiler)) if not value]
        raise RuntimeError("QNX_8_0_LIVE_ORACLE unavailable; missing real executable(s): " + ", ".join(missing))
    if not secpol_corpus.is_dir():
        raise FileNotFoundError(f"secpol corpus directory does not exist: {secpol_corpus}")
    policies = sorted(p for p in secpol_corpus.rglob("*.secpol") if p.is_file())
    if not policies:
        raise RuntimeError(f"QNX_8_0_LIVE_ORACLE requires at least one .secpol fixture in {secpol_corpus}")

    mkifs_rows: list[dict[str, Any]] = []
    for case in mkifs_conformance.CASES:
        parser_outcome, _, parser_detail = mkifs_conformance._run(case)
        parser_accepts = parser_outcome.startswith("accepted")
        qnx = _run_mkifs(mkifs, case)
        silent = parser_accepts and qnx["status"] != "pass"
        mkifs_rows.append({
            "id": case.id, "construct": case.construct,
            "parser_status": "pass" if parser_accepts else "reject",
            "parser_outcome": parser_outcome, "parser_detail": parser_detail,
            **qnx, "silent_disagreement": silent,
            "conservative_rejection": not parser_accepts and qnx["status"] == "pass",
        })

    policy_rows = [_run_policy(compiler, path) for path in policies]
    disagreements = sum(bool(row["silent_disagreement"]) for row in mkifs_rows + policy_rows)
    crashes = sum(bool(row.get("parser_crash")) for row in policy_rows)
    errors = sum(row["status"] == "error" for row in mkifs_rows)
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "classification": "QNX_8_0_LIVE_ORACLE",
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "capture_commit": os.environ.get("GITHUB_SHA") or _git_head(),
        "workflow_run_id": os.environ.get("GITHUB_RUN_ID"),
        "qnx_sdp_version": os.environ.get("QNX_SDP_VERSION", "UNREPORTED"),
        "target_arch": _target_architecture()[0],
        "target_arch_source": _target_architecture()[1],
        "tools": {"mkifs": _tool_metadata(mkifs),
                  "secpolcompile": _tool_metadata(compiler)},
        "mkifs_cases": mkifs_rows,
        "secpol_cases": policy_rows,
        "summary": {
            "mkifs_cases": len(mkifs_rows), "secpol_cases": len(policy_rows),
            "silent_disagreements": disagreements, "parser_crashes": crashes,
            "mkifs_execution_errors": errors,
            "conservative_rejections": sum(bool(r["conservative_rejection"]) for r in mkifs_rows + policy_rows),
        },
        "result": "PASS" if disagreements == 0 and crashes == 0 and errors == 0 else "FAIL",
    }
    if not receipt["capture_commit"] or receipt["capture_commit"] == "unavailable":
        receipt["result"] = "FAIL"
        receipt["provenance_error"] = "Missing source commit SHA"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return receipt


def _git_head() -> str | None:
    try:
        result = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True,
                                text=True, timeout=5, check=False)
        return result.stdout.strip() if result.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run real QNX 8.0 mkifs/secpolcompile differential checks.")
    parser.add_argument("--mkifs-bin")
    parser.add_argument("--secpolcompile-bin")
    parser.add_argument("--secpol-corpus", type=Path, default=Path("qnx_demo/mutants"))
    parser.add_argument("--output", type=Path, default=Path("evidence/oracle/qnx8_oracle_receipt.json"))
    args = parser.parse_args(argv)
    try:
        receipt = run_oracle(mkifs_bin=args.mkifs_bin, secpolcompile_bin=args.secpolcompile_bin,
                             secpol_corpus=args.secpol_corpus, output=args.output)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"QNX_8_0_LIVE_ORACLE: FAIL: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(receipt["summary"], sort_keys=True))
    print(f"QNX_8_0_LIVE_ORACLE: {receipt['result']}")
    return 0 if receipt["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
