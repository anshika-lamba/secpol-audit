# Test Report

- **Revision**: `bf40e49` (`arena/3ff7979d-secpol-audit`)
- **Host Test Suite**: `.venv/bin/pytest -q` → **246 PASSED, 0 FAILED, 0 SKIPPED**
- **Bytecode Check**: `.venv/bin/python3 -m compileall -q secpol_audit tests` → **PASSED**
- **QNX Live Runtime (`qcc` / `secpolcompile` / QEMU x86_64 TCG)**: **NOT RUN** locally (`NO_QNX_SDK` in sandbox; configured in `.github/workflows/qemu-sentry.yml`).
- **ARM64 / Physical Hardware**: **NOT RUN**.
