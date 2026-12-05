"""Registry for verification, demo, explanation, review and trace subcommands."""

from __future__ import annotations

import argparse
from importlib import import_module

_MODULES = ("bench", "equiv", "demo", "explain", "review", "trace", "mkifs_conformance")


def register(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    for name in _MODULES:
        try:
            mod = import_module(f"secpol_audit.{name}")
        except ModuleNotFoundError as exc:  # a module not yet shipped in this build
            if exc.name != f"secpol_audit.{name}":
                raise
            continue
        mod.register(sub)
