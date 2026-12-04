#!/usr/bin/env python3
"""Verify the detached SHA-256 inventory retained with QNX Run 46 evidence."""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path


_LINE = re.compile(r"^([0-9a-f]{64})  (.+)$")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_checksums(root: Path, inventory: Path) -> list[str]:
    errors: list[str] = []
    root = root.resolve()
    inventory = inventory if inventory.is_absolute() else root / inventory
    try:
        inventory_resolved = inventory.resolve(strict=True)
        inventory_resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        return [f"checksum inventory is missing or outside repository root: {exc}"]
    if inventory.is_symlink():
        return ["checksum inventory must not be a symlink"]

    try:
        lines = inventory_resolved.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        return [f"cannot read checksum inventory: {exc}"]
    if not lines:
        return ["checksum inventory is empty"]

    seen: set[str] = set()
    verified = 0
    for number, line in enumerate(lines, start=1):
        match = _LINE.fullmatch(line)
        if match is None:
            errors.append(f"line {number}: expected '<sha256><two spaces><relative path>'")
            continue
        expected, name = match.groups()
        relative = Path(name)
        if relative.is_absolute() or not name or any(part in ("", ".", "..") for part in name.split("/")):
            errors.append(f"line {number}: unsafe inventory path {name!r}")
            continue
        if name in seen:
            errors.append(f"line {number}: duplicate inventory path {name!r}")
            continue
        seen.add(name)
        candidate = inventory_resolved.parent / relative
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(root)
        except (OSError, ValueError) as exc:
            errors.append(f"line {number}: missing or escaping file {name!r}: {exc}")
            continue
        if candidate.is_symlink() or not resolved.is_file():
            errors.append(f"line {number}: inventory entry must be a regular, non-symlink file ({name})")
            continue
        actual = _sha256(resolved)
        if actual != expected:
            errors.append(f"line {number}: SHA-256 mismatch for {name!r} (expected {expected}, got {actual})")
            continue
        verified += 1

    if errors:
        return errors
    return [f"verified {verified} Run 46 evidence inventory entries"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument(
        "--inventory", type=Path,
        default=Path("evidence/run_46/SHA256SUMS.txt"),
        help="checksum inventory path relative to --root",
    )
    args = parser.parse_args()
    result = verify_checksums(args.root, args.inventory)
    if result and result[0].startswith("verified "):
        print(f"Run 46 checksum inventory: PASS ({result[0]})")
        return 0
    for error in result:
        print(f"ERROR: {error}", file=sys.stderr)
    print(f"Run 46 checksum inventory: FAIL ({len(result)} issue(s))", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
