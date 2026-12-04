from __future__ import annotations

from pathlib import Path

import pytest

from harness.verify_elf_arch import verify_elf_architecture


def _elf_header(machine: int, *, elf_class: int = 2, data: int = 1) -> bytes:
    header = bytearray(20)
    header[:4] = b"\x7fELF"
    header[4] = elf_class
    header[5] = data
    header[6] = 1
    header[18:20] = machine.to_bytes(2, byteorder="little")
    return bytes(header)


@pytest.mark.parametrize(
    ("architecture", "machine"),
    [("x86_64", 62), ("aarch64le", 183)],
)
def test_accepts_expected_64_bit_little_endian_elf(
    tmp_path: Path, architecture: str, machine: int
) -> None:
    binary = tmp_path / "smoke"
    binary.write_bytes(_elf_header(machine))

    verify_elf_architecture(binary, architecture)


def test_rejects_wrong_machine(tmp_path: Path) -> None:
    binary = tmp_path / "wrong-arch"
    binary.write_bytes(_elf_header(62))

    with pytest.raises(ValueError, match="expected aarch64le"):
        verify_elf_architecture(binary, "aarch64le")


def test_rejects_non_elf_file(tmp_path: Path) -> None:
    binary = tmp_path / "not-elf"
    binary.write_bytes(b"not an executable")

    with pytest.raises(ValueError, match="missing ELF magic"):
        verify_elf_architecture(binary, "aarch64le")


def test_rejects_truncated_header(tmp_path: Path) -> None:
    binary = tmp_path / "truncated"
    binary.write_bytes(b"\x7fELF")

    with pytest.raises(ValueError, match="truncated ELF header"):
        verify_elf_architecture(binary, "aarch64le")


def test_rejects_32_bit_elf(tmp_path: Path) -> None:
    binary = tmp_path / "elf32"
    binary.write_bytes(_elf_header(183, elf_class=1))

    with pytest.raises(ValueError, match="ELFCLASS64"):
        verify_elf_architecture(binary, "aarch64le")


def test_rejects_big_endian_elf(tmp_path: Path) -> None:
    binary = tmp_path / "big-endian"
    binary.write_bytes(_elf_header(183, data=2))

    with pytest.raises(ValueError, match="little-endian"):
        verify_elf_architecture(binary, "aarch64le")
