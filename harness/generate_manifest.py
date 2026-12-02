#!/usr/bin/env python3
"""Generate a per-run provenance receipt for captured QNX 8.0 artifacts.

The receipt records integrity hashes and CI-provided run metadata. It is not a
cryptographic attestation of runner identity, wall-clock time, or capture origin.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _cmd_output(command: list[str]) -> str:
    try:
        result = subprocess.run(
            command,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        output = (result.stdout or result.stderr or "").strip().splitlines()
        return output[0] if output else "unavailable"
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


def _env(name: str) -> str | None:
    value = os.environ.get(name, "").strip()
    return value or None


def _artifact_files(root: Path, suffix: str, *, recursive: bool) -> list[Path]:
    """Return regular artifacts while rejecting symlinked inputs.

    A provenance receipt must not silently hash bytes outside its declared
    evidence, policy, or image directory through a symlink.
    """
    if root.is_symlink():
        raise ValueError(f"Refusing symlinked provenance input directory: {root}")
    if not root.exists():
        raise FileNotFoundError(f"Missing provenance input directory: {root}")
    if not root.is_dir():
        raise ValueError(f"Provenance input path is not a directory: {root}")

    resolved_root = root.resolve(strict=True)
    candidates = root.rglob("*") if recursive else root.glob("*")
    artifacts: list[Path] = []
    for path in sorted(candidates):
        if path.is_symlink():
            raise ValueError(f"Refusing symlink in provenance input tree: {path}")
        if not path.is_file() or not path.name.endswith(suffix):
            continue
        resolved_path = path.resolve(strict=True)
        if not resolved_path.is_relative_to(resolved_root):
            raise ValueError(f"Provenance input escapes declared directory: {path}")
        artifacts.append(path)
    return artifacts


def build_manifest(
    *,
    evidence_dir: Path | None = None,
    policies_dir: Path | None = None,
    images_dir: Path | None = None,
    build_command: str = "make qemu-sentry qemu-blast qemu-adas-blast secpolgen-image",
) -> dict[str, Any]:
    ev_dir = evidence_dir or (REPO_ROOT / "evidence")
    pol_dir = policies_dir or (REPO_ROOT / "qnx_demo" / "mutants")
    img_dir = images_dir or (REPO_ROOT / "qnx_demo" / "build")

    raw_logs: dict[str, str] = {}
    for path in _artifact_files(ev_dir, ".log", recursive=True):
        raw_logs[path.relative_to(ev_dir).as_posix()] = _sha256_file(path)

    policies: dict[str, str] = {}
    for path in _artifact_files(pol_dir, ".secpol", recursive=False):
        policies[path.name] = _sha256_file(path)

    images: dict[str, str] = {}
    compiled_policies: dict[str, str] = {}
    generated_policies: dict[str, str] = {}
    for path in _artifact_files(img_dir, ".secpol", recursive=True):
        generated_policies[path.relative_to(img_dir).as_posix()] = _sha256_file(path)
    for path in _artifact_files(img_dir, ".ifs", recursive=True):
        images[path.relative_to(img_dir).as_posix()] = _sha256_file(path)
    for path in _artifact_files(img_dir, ".secpol.bin", recursive=True):
        compiled_policies[path.relative_to(img_dir).as_posix()] = _sha256_file(path)

    repository = _env("GITHUB_REPOSITORY")
    run_id = _env("GITHUB_RUN_ID")
    server_url = (_env("GITHUB_SERVER_URL") or "https://github.com").rstrip("/")
    run_url = (
        f"{server_url}/{repository}/actions/runs/{run_id}"
        if repository and run_id
        else None
    )

    source_commit = _env("GITHUB_SHA") or _cmd_output(["git", "rev-parse", "HEAD"])
    receipt_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    qnx_sdp_version = _env("QNX_SDP_VERSION") or "unreported"
    qcc_version = _cmd_output(["qcc", "--version"])
    qemu_version = _cmd_output(["qemu-system-x86_64", "--version"])

    return {
        "schema_version": 2,
        # Legacy top-level aliases are retained for existing consumers.
        # capture_date now explicitly aliases receipt generation time; it is
        # not a claim that every input was captured at that exact instant.
        "source_commit": source_commit,
        "capture_date": receipt_time,
        "qnx_sdp_version": qnx_sdp_version,
        "qcc_version": qcc_version,
        "qemu_version": qemu_version,
        "capture": {
            "kind": _env("SECPOL_CAPTURE_KIND") or "unspecified",
            "receipt_generated_at_utc": receipt_time,
            "source_commit": source_commit,
            "repository": repository,
            "workflow": {
                "name": _env("GITHUB_WORKFLOW"),
                "run_id": run_id,
                "run_attempt": _env("GITHUB_RUN_ATTEMPT"),
                "run_url": run_url,
                "event": _env("GITHUB_EVENT_NAME"),
                "ref": _env("GITHUB_REF"),
            },
            "runner": {
                "os": _env("RUNNER_OS"),
                "architecture": _env("RUNNER_ARCH"),
            },
        },
        "environment": {
            "qnx_sdp_baseline": _env("QNX_SDP_BASELINE"),
            "qnx_sdp_version": qnx_sdp_version,
            "qnx_target": _env("QNX_TARGET"),
            "qcc_version": qcc_version,
            "qemu_version": qemu_version,
            "qnx_host_toolchain_root": _env("QNX_HOST"),
        },
        "build_command": build_command,
        "policies_sha256": policies,
        "generated_policies_sha256": generated_policies,
        "compiled_policies_sha256": compiled_policies,
        "images_sha256": images,
        "evidence_logs_sha256": raw_logs,
        "integrity_statement": (
            "SHA-256 hashes detect content drift relative to this receipt. "
            "This unsigned receipt does not authenticate capture origin or time."
        ),
        "attestation": (
            "Unsigned SHA-256 integrity receipt only; it does not authenticate "
            "who captured the evidence or when."
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a QNX capture provenance receipt.")
    parser.add_argument(
        "-o",
        "--out",
        type=Path,
        default=REPO_ROOT / "evidence" / "MANIFEST.json",
        help="Output receipt path.",
    )
    parser.add_argument("--evidence-dir", type=Path, default=None, help="Directory tree containing captured logs.")
    parser.add_argument("--policies-dir", type=Path, default=None, help="Directory containing source .secpol policies.")
    parser.add_argument("--images-dir", type=Path, default=None, help="Directory containing generated IFS and compiled policies.")
    parser.add_argument("--build-command", default="make qemu-sentry qemu-blast qemu-adas-blast secpolgen-image")
    args = parser.parse_args(argv)

    manifest = build_manifest(
        evidence_dir=args.evidence_dir,
        policies_dir=args.policies_dir,
        images_dir=args.images_dir,
        build_command=args.build_command,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote provenance receipt: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
