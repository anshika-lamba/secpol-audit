#!/usr/bin/env python3
"""Verify evidence/MANIFEST.json structure and SHA-256 integrity.

This detects missing or modified artifacts. Hashes alone do not authenticate
who captured an artifact or when it was produced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _confined(root: Path, path: Path, label: str) -> Path:
    resolved_root = root.resolve()
    resolved = path.resolve()
    try:
        resolved.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"{label}: path escapes repository root ({path})") from exc
    if not resolved.is_file():
        raise ValueError(f"{label}: file is missing ({path})")
    return resolved


def _resolve_policy(root: Path, name: str) -> Path:
    matches = [p for p in root.rglob(name) if ".git" not in p.parts]
    if len(matches) != 1:
        raise ValueError(f"policy {name!r}: expected one repository file, found {len(matches)}")
    return _confined(root, matches[0], f"policy {name!r}")


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate keys instead of silently accepting the last value."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def verify_manifest(
    root: Path, manifest_path: Path, *, require_capture_provenance: bool = False,
    expected_commit: str | None = None,
) -> list[str]:
    errors: list[str] = []
    try:
        data = json.loads(
            manifest_path.read_text(encoding="utf-8"),
            object_pairs_hook=_unique_json_object,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return [f"cannot read manifest: {exc}"]
    if not isinstance(data, dict):
        return ["manifest root must be a JSON object"]

    commit = data.get("source_commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        errors.append("source_commit must be a full 40-character lowercase Git SHA")

    capture_date = data.get("capture_date")
    if not isinstance(capture_date, str):
        errors.append("capture_date must be an ISO-8601 string")
    else:
        try:
            datetime.fromisoformat(capture_date.replace("Z", "+00:00"))
        except ValueError:
            errors.append("capture_date is not valid ISO-8601")

    if expected_commit is not None and commit != expected_commit:
        errors.append(f"source_commit mismatch: expected {expected_commit}, got {commit}")

    if require_capture_provenance:
        if data.get("schema_version") != 2:
            errors.append("schema_version must be 2 when capture provenance is required")
        capture = data.get("capture")
        if not isinstance(capture, dict):
            errors.append("capture must be an object when capture provenance is required")
            capture = {}
        if capture.get("kind") in (None, "", "unspecified"):
            errors.append("capture.kind must identify a concrete capture method")
        if capture.get("source_commit") != commit:
            errors.append("capture.source_commit must match top-level source_commit")
        if capture.get("receipt_generated_at_utc") != capture_date:
            errors.append("capture.receipt_generated_at_utc must match capture_date")
        repository = capture.get("repository")
        if not isinstance(repository, str) or not re.fullmatch(r"[^/\\s]+/[^/\\s]+", repository):
            errors.append("capture.repository must be owner/repository")
        workflow = capture.get("workflow")
        if not isinstance(workflow, dict):
            errors.append("capture.workflow must be an object")
            workflow = {}
        for key in ("name", "run_id", "run_attempt", "event", "ref"):
            value = workflow.get(key)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"capture.workflow.{key} must be a non-empty string")
        run_id = workflow.get("run_id")
        if isinstance(run_id, str) and run_id.isdigit() and isinstance(repository, str):
            expected_url = f"https://github.com/{repository}/actions/runs/{run_id}"
            if workflow.get("run_url") != expected_url:
                errors.append("capture.workflow.run_url does not match repository and run_id")
        else:
            errors.append("capture.workflow.run_url cannot be verified without repository and numeric run_id")
        runner = capture.get("runner")
        if not isinstance(runner, dict):
            errors.append("capture.runner must be an object")
            runner = {}
        for key in ("os", "architecture"):
            value = runner.get(key)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"capture.runner.{key} must be a non-empty string")
        environment = data.get("environment")
        if not isinstance(environment, dict):
            errors.append("environment must be an object")
            environment = {}
        for key in ("qnx_sdp_baseline", "qnx_sdp_version", "qnx_target", "qcc_version", "qemu_version", "qnx_host_toolchain_root"):
            value = environment.get(key)
            if not isinstance(value, str) or not value.strip() or value == "unreported":
                errors.append(f"environment.{key} must be reported")
        if not isinstance(data.get("build_command"), str) or not data["build_command"].strip():
            errors.append("build_command must be a non-empty string")
        for key in ("integrity_statement", "attestation"):
            value = data.get(key)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"{key} must explain the receipt's trust limitations")
        if not data.get("evidence_logs_sha256"):
            errors.append("evidence_logs_sha256 must contain at least one captured log")
        if not data.get("policies_sha256"):
            errors.append("policies_sha256 must contain at least one source policy")

    sections = (
        ("policies_sha256", _resolve_policy),
        ("evidence_logs_sha256", lambda _root, name: manifest_path.parent / name),
    )
    if require_capture_provenance:
        sections += (
            ("generated_policies_sha256", lambda _root, name: _root / "qnx_demo" / "build" / name),
            ("compiled_policies_sha256", lambda _root, name: _root / "qnx_demo" / "build" / name),
            ("images_sha256", lambda _root, name: _root / "qnx_demo" / "build" / name),
        )
    for section, resolver in sections:
        entries = data.get(section)
        if not isinstance(entries, dict) or not entries:
            errors.append(f"{section} must be a non-empty object")
            continue
        for name, expected in sorted(entries.items()):
            if not isinstance(name, str) or not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                errors.append(f"{section}.{name}: expected a lowercase SHA-256 digest")
                continue
            try:
                path = _confined(root, resolver(root, name), f"{section}.{name}")
            except (ValueError, OSError) as exc:
                errors.append(str(exc))
                continue
            actual = _sha256(path)
            if actual != expected:
                errors.append(f"{section}.{name}: SHA-256 mismatch (expected {expected}, got {actual})")

    retained = data.get("retained_logs_not_recaptured", {})
    if retained and not isinstance(retained, dict):
        errors.append("retained_logs_not_recaptured must be an object")
        retained = {}
    if retained:
        names = retained.get("logs", [])
        if not isinstance(names, list) or any(not isinstance(name, str) for name in names):
            errors.append("retained_logs_not_recaptured.logs must be a list of paths")
        else:
            hashes = data.get("evidence_logs_sha256", {})
            for name in names:
                if name not in hashes:
                    errors.append(f"retained log {name!r} has no hash entry")
        if not isinstance(retained.get("note"), str) or not retained.get("note", "").strip():
            errors.append("retained_logs_not_recaptured.note must explain capture provenance")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="repository root")
    parser.add_argument("--manifest", type=Path, default=Path("evidence/MANIFEST.json"), help="manifest path relative to --root")
    parser.add_argument("--require-capture-provenance", action="store_true", help="Require a complete schema-v2 QNX capture receipt, not just legacy hashes")
    parser.add_argument("--expected-commit", help="Require the receipt's source commit to equal this full Git SHA")
    args = parser.parse_args()
    root = args.root.resolve()
    manifest = args.manifest if args.manifest.is_absolute() else root / args.manifest
    errors = verify_manifest(root, manifest, require_capture_provenance=args.require_capture_provenance, expected_commit=args.expected_commit)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"Evidence manifest: FAIL ({len(errors)} issue(s))", file=sys.stderr)
        return 1
    print("Evidence manifest: PASS (hash integrity and manifest structure)")
    print("NOTE: capture origin and time require a separately verified artifact attestation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
