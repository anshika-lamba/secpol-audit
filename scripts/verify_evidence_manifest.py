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


def verify_manifest(root: Path, manifest_path: Path) -> list[str]:
    errors: list[str] = []
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"cannot read manifest: {exc}"]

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

    sections = (
        ("policies_sha256", _resolve_policy),
        ("evidence_logs_sha256", lambda _root, name: manifest_path.parent / name),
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
    args = parser.parse_args()
    root = args.root.resolve()
    manifest = args.manifest if args.manifest.is_absolute() else root / args.manifest
    errors = verify_manifest(root, manifest)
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
