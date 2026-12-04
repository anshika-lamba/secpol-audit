#!/usr/bin/env python3
"""Fail-closed verifier for the live QNX resource-manager codelab capture."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


ALLOW = re.compile(
    r"^ATTACH=ALLOW path=/dev/codelab_allow pid=\d+ id=\d+$", re.MULTILINE
)
CLIENT = re.compile(
    r"^CLIENT_OPEN=ALLOW path=/dev/codelab_allow pid=\d+$", re.MULTILINE
)
DENY = re.compile(
    r"^ATTACH=DENIED path=/dev/codelab_deny pid=\d+ errno=13 \(.+\)$",
    re.MULTILINE,
)


def verify(text: str) -> list[str]:
    failures: list[str] = []
    if text.count("=== CODELAB_RESMGR_BEGIN ===") != 1:
        failures.append("missing or duplicate resource-manager exercise start marker")
    if text.count("=== SECPOL_AUDIT_DONE ===") != 1:
        failures.append("missing or duplicate QEMU completion marker")

    matches = []
    for label, pattern in (("allowed attach", ALLOW), ("client open", CLIENT), ("denied attach", DENY)):
        found = list(pattern.finditer(text))
        if len(found) != 1:
            failures.append(f"expected exactly one {label} record; found {len(found)}")
        else:
            matches.append((label, found[0].start()))

    start = text.find("=== CODELAB_RESMGR_BEGIN ===")
    done = text.find("=== SECPOL_AUDIT_DONE ===")
    if len(matches) == 3 and not (
        start < matches[0][1] < matches[1][1] < matches[2][1] < done
    ):
        failures.append("expected start, allowed attach, successful client open, denied attach, then completion")

    if "ATTACH=ALLOW path=/dev/codelab_deny" in text:
        failures.append("denied pathname was unexpectedly attached")
    if "CLIENT_OPEN=ALLOW path=/dev/codelab_deny" in text:
        failures.append("client unexpectedly opened the denied pathname")
    if "ATTACH=DENIED path=/dev/codelab_deny" in text and not DENY.search(text):
        failures.append("denied attachment did not report EACCES (errno=13)")

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    try:
        content = args.log.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"CODELAB_RESMGR: ERROR: {exc}", file=sys.stderr)
        return 2
    failures = verify(content)
    if failures:
        print("CODELAB_RESMGR: FAIL")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print("CODELAB_RESMGR: PASS")
    print("- live resource-manager attachment allowed on /dev/codelab_allow")
    print("- separate client opened the attached pathname")
    print("- /dev/codelab_deny rejected with EACCES (errno=13)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
