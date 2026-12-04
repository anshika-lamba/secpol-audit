#!/usr/bin/env python3
"""Grade the QNX policy codelab challenge for safety AND preserved functionality.

Exit codes: 0 = accepted, 1 = semantic requirements failed, 2 = input/parse error.
This is a focused exercise grader, not a general policy-equivalence proof.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from secpol_audit.parser_secpol import parse_secpol_file  # noqa: E402
from secpol_audit.paths import analyze_paths  # noqa: E402


REQUIRED_TYPES = {"sensor_hal_t", "logger_helper_t", "web_ui_t"}


def grade(path: Path) -> list[str]:
    policy = parse_secpol_file(path)
    failures: list[str] = []

    missing = REQUIRED_TYPES - set(policy.types)
    if missing:
        failures.append("required challenge types missing: " + ", ".join(sorted(missing)))

    # The challenge must retain the web UI's legitimate IPC to its helper.
    if not any(
        "web_ui_t" in rule.sources and "logger_helper_t" in rule.targets
        for rule in policy.connect_rules
    ):
        failures.append(
            "required functionality removed: preserve allow web_ui_t logger_helper_t : channel connect"
        )

    # Preserve the sensor HAL's declared device attachment and core ability profile.
    if not any(
        "sensor_hal_t" in rule.types and any(p.path == "/dev/sensor_hal" for p in rule.paths)
        for rule in policy.attach_rules
    ):
        failures.append("required functionality removed: sensor_hal_t must retain /dev/sensor_hal attachment")

    sensor_abilities = [
        ability
        for rule in policy.ability_rules
        if "sensor_hal_t" in rule.sources
        for ability in rule.abilities
    ]
    has_mem_phys = any(
        ability.name == "mem_phys"
        and ability.args == ("0xfd000000-0xfd010000",)
        and "nonroot" in ability.modifiers
        for ability in sensor_abilities
    )
    if not has_mem_phys:
        failures.append(
            "required sensor HAL ability removed: nonroot mem_phys:0xfd000000-0xfd010000"
        )
    if not any(ability.name == "pathspace" for ability in sensor_abilities):
        failures.append("required sensor HAL ability removed: pathspace")

    # The unsafe privilege-transition grants are the challenge's attack surface.
    forbidden = {
        ("web_ui_t", "logger_helper_t"),
        ("logger_helper_t", "sensor_hal_t"),
    }
    remaining: list[str] = []
    for rule in policy.ability_rules:
        for src in rule.sources:
            for ability in rule.abilities:
                if ability.name != "settypeid":
                    continue
                for dst in ability.args:
                    if (src, dst) in forbidden:
                        remaining.append(f"{src} -> {dst}")
    if remaining:
        failures.append("unsafe settypeid transition(s) remain: " + ", ".join(sorted(set(remaining))))

    analysis = analyze_paths(policy)
    if analysis.escalation_paths:
        chains = sorted({p.chain_str() for p in analysis.escalation_paths})
        failures.append("static escalation path(s) remain: " + "; ".join(chains))

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Grade the secpol-audit hands-on codelab challenge.")
    parser.add_argument("policy", nargs="?", type=Path, default=Path("codelab/starter/challenge.secpol"))
    args = parser.parse_args()
    try:
        failures = grade(args.policy)
    except Exception as exc:  # fail closed on malformed or unreadable input
        print(f"CHALLENGE GRADE: ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if failures:
        print("CHALLENGE GRADE: NOT ACCEPTED")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print("CHALLENGE GRADE: ACCEPTED")
    print("- no static escalation paths")
    print("- required functionality preserved: types, sensor HAL capabilities and device attachment")
    print("- web_ui_t -> logger_helper_t channel-connect functionality preserved")
    print("- unsafe challenge settypeid transitions removed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
