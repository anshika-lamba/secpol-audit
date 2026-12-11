#!/usr/bin/env python3
"""Verify the controlled runtime audit of the pinned upstream PRUDENCE policy."""
from __future__ import annotations

import argparse
import re
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    text = args.log.read_text(encoding="utf-8", errors="replace")

    required = (
        r"PRUDENCE_SUPERVISOR_START pid=\d+",
        r"PRUDENCE_MOTOR_TRANSITION=ALLOW parent_pid=\d+ child_pid=\d+",
        r"PRUDENCE_MOTOR_ATTACH=ALLOW path=/dev/rover/motor pid=\d+",
        r"PRUDENCE_ROVER_IO_TRANSITION=ALLOW parent_pid=\d+ child_pid=\d+",
        r"PRUDENCE_ROVER_IO_ATTACH=ALLOW path=/dev/rover/status pid=\d+",
        r"PRUDENCE_AI_TRANSITION=ALLOW parent_pid=\d+ child_pid=\d+",
        r"PRUDENCE_AI_TO_MOTOR_TRANSITION=DENY stage=(?:settypeid|spawn) errno=\d+",
        r"PRUDENCE_AI_MOTOR_ATTACH=DENY (?:stage=dispatch_create |path=/dev/rover/motor )errno=(?:1|13) pid=\d+",
        r"PRUDENCE_AI_DONE failures=0",
        r"PRUDENCE_SUPERVISOR_DONE failures=0",
        r"PRUDENCE_POLICY_RUNTIME_AUDIT_DONE",
    )
    missing = [pattern for pattern in required if re.search(pattern, text) is None]
    if missing:
        for pattern in missing:
            print(f"MISSING: {pattern}")
        raise SystemExit(1)

    # The transition and child attach records must refer to distinct, captured
    # processes; this prevents a static label from standing in for runtime proof.
    motor_transition = re.search(
        r"PRUDENCE_MOTOR_TRANSITION=ALLOW parent_pid=(\d+) child_pid=(\d+)", text
    )
    motor_attach = re.search(r"PRUDENCE_MOTOR_ATTACH=ALLOW path=/dev/rover/motor pid=(\d+)", text)
    rover_transition = re.search(
        r"PRUDENCE_ROVER_IO_TRANSITION=ALLOW parent_pid=(\d+) child_pid=(\d+)", text
    )
    rover_attach = re.search(r"PRUDENCE_ROVER_IO_ATTACH=ALLOW path=/dev/rover/status pid=(\d+)", text)
    assert motor_transition and motor_attach and rover_transition and rover_attach
    if motor_transition.group(2) != motor_attach.group(1):
        raise SystemExit("motor attach PID does not match the transitioned child")
    if rover_transition.group(2) != rover_attach.group(1):
        raise SystemExit("rover_io attach PID does not match the transitioned child")

    print("PRUDENCE_POLICY_RUNTIME_AUDIT: PASS")
    print("  supervisor -> motor type -> /dev/rover/motor attach: ALLOW")
    print("  supervisor -> rover_io type -> /dev/rover/status attach: ALLOW")
    print("  AI -> motor type transition: DENY")
    print("  AI -> /dev/rover/motor attach: DENY")
    print("  child PIDs correlated to successful type transitions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
