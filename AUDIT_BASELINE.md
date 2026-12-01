# Audit Baseline

- **Repository**: `anshika-lamba/secpol-audit`
- **Branch / Revision**: `arena/3ff7979d-secpol-audit` (`bf40e49`)
- **Python**: 3.11 (`.venv`), zero mandatory third-party runtime dependencies

## Existing Functionality
- `secpol-audit check`: Static `.secpol` and `build.ifs` wiring & escalation analysis (text, JSON, SARIF).
- `secpol-audit diff`: Semantic privilege-expansion diff between two `.secpol` policies.
- `secpol-audit fix`: Constrained minimum-cut remediation (`compute_min_cut_edges`, `remediate_policy_text`) with `--receipt-out` fail-closed verification.
- `secpol-audit blast`: Concentric blast-radius analysis joining static policy, `KPROBE_JSON`, and `SECPOLEV_JSON` with `--expected-probes-file` manifest validation.

## Test Baseline
- `.venv/bin/pytest -q`: **246 passed** (host-side unit, parser, startup-wiring, diff, remediation, exhaustive-oracle, and adversarial tests).
- `.venv/bin/python3 -m compileall -q secpol_audit tests`: **passed**.

## QNX-Specific Functionality & Limitations
- `qnx_demo/kprobe.c` uses `secpol_get_type_id(NULL, target_type)` (`uint32_t`, `SECPOL_INVALID_TYPE`) and `secpol_posix_spawnattr_settypeid()`.
- **QNX 8.0 SDK / QEMU**: Not installed in this sandbox (`NO_QNX_SDK`), so live QNX `qcc` / `secpolcompile` compilation and QEMU boot execution are **NOT RUN** locally and are delegated to `.github/workflows/qemu-sentry.yml`.
