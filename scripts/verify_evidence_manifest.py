#!/usr/bin/env python3
"""Verify the integrity and internal consistency of evidence/MANIFEST.json.

This verifies file integrity, not capture authenticity. SHA-256 hashes alone do
not prove who produced an artifact or when it was produced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_policy(root: Path, name: str) -> Path:
    # Policy keys are basenames in the current manifest. Require one unambiguous
    # match rather than guessing which copy is authoritative.
    matches = [p for p in root.rglob(name) if ".git" not in p.parts]
    if len(matches) != 1:
        raise ValueError(f"policy {name!r}: expected one repository file, found {len(matches)}")
    return matches[0]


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

    for section, resolver in (
        ("policies_sha256", _resolve_policy),
        ("evidence_logs_sha256", lambda r, n: r / n),
    ):
        entries = data.get(section)
        if not isinstance(entries, dict) or not entries:
            errors.append(f"{section} must be a non-empty object")
            continue
        for name, expected in sorted(entries.items()):
            if not isinstance(name, str) or not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                errors.append(f"{section}.{name}: expected a lowercase SHA-256 digest")
                continue
            try:
                path = resolver(root, name)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            if not path.is_file():
                errors.append(f"{section}.{name}: file is missing ({path})")
                continue
            actual = sha256(path)
            if actual != expected:
                errors.append(f"{section}.{name}: SHA-256 mismatch (expected {expected}, got {actual})")

    retained = data.get("retained_logs_not_recaptured", {})
    if retained:
        names = retained.get("logs", [])
        if not isinstance(names, list) or any(not isinstance(n, str) for n in names):
            errors.append("retained_logs_not_recaptured.logs must be a list of paths")
        else:
            hashed_logs = data.get("evidence_logs_sha256", {})
            for name in names:
                if name not in hashed_logs:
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
    print("NOTE: this does not authenticate capture origin or time; use a verified artifact attestation for that.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
