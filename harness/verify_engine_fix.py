"""Compatibility entry point for the packaged QNX engine-fix verifier."""

from __future__ import annotations

import sys

from secpol_audit.verify_engine_fix import (
    EXPECTED_MUTANT,
    EXPECTED_RECORD_COUNTS,
    main,
    sha256_text,
    validate_engine_fix,
)

__all__ = ["EXPECTED_MUTANT", "EXPECTED_RECORD_COUNTS", "sha256_text", "validate_engine_fix", "main"]

if __name__ == "__main__":
    sys.exit(main())
