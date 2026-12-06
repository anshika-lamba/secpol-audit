"""Compatibility entry point for the packaged QNX engine-fix verifier."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from secpol_audit.verify_engine_fix import (  # noqa: E402
    EXPECTED_MUTANT,
    EXPECTED_RECORD_COUNTS,
    main,
    sha256_text,
    validate_engine_fix,
)

__all__ = ["EXPECTED_MUTANT", "EXPECTED_RECORD_COUNTS", "sha256_text", "validate_engine_fix", "main"]

if __name__ == "__main__":
    sys.exit(main())
