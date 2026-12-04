#!/usr/bin/env python3
"""Verify the ELF architecture of QNX cross-compiled smoke binaries."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ELF_MACHINE = {
    "x86_64": 62,
    "aarch64le": 183,
}


def verify_elf_architecture(path: Path, architecture: str) -> None:
    """Raise ValueError unless path is a 64-bit little-endian ELF for architecture."""
    try:
        header = path.read_bytes()[:20]
    except OSError as exc:
        raise ValueError(f"{path}: cannot read file: {exc}") from exc

    # Check the identifying bytes before header length so short, arbitrary files
    # are classified as non-ELF rather than as truncated ELF headers.
    if header[:4] != b"\x7fELF":
        raise ValueError(f"{path}: missing ELF magic")
    if len(header) < 20:
        raise ValueError(f"{path}: truncated ELF header")
    if header[4] != 2:
        raise ValueError(f"{path}: expected ELFCLASS64, got EI_CLASS={header[4]}")
    if header[5] != 1:
        raise ValueError(f"{path}: expected little-endian ELF, got EI_DATA={header[5]}")

    machine = int.from_bytes(header[18:20], byteorder="little")
    expected = ELF_MACHINE[architecture]
    if machine != expected:
        raise ValueError(
            f"{path}: expected {architecture} e_machine={expected}, got {machine}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail unless every input is a 64-bit little-endian ELF for the selected QNX target."
    )
    parser.add_argument("--architecture", choices=sorted(ELF_MACHINE), required=True)
    parser.add_argument("binaries", nargs="+", type=Path)
    args = parser.parse_args(argv)

    errors: list[str] = []
    for path in args.binaries:
        try:
            verify_elf_architecture(path, args.architecture)
        except ValueError as exc:
            errors.append(str(exc))

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1

    for path in args.binaries:
        print(f"ELF_ARCH_OK architecture={args.architecture} path={path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
