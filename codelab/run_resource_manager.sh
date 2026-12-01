#!/usr/bin/env bash
# Compile, package, and boot the codelab's own persistent resource manager.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
QNX_ENV_FILE="${QNX_ENV:-$HOME/qnx800/qnxsdp-env.sh}"
if [[ -r "$QNX_ENV_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$QNX_ENV_FILE"
fi
for tool in qcc secpolcompile mkifs qemu-system-x86_64; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "NOT RUN: $tool unavailable; source QNX SDP 8.0 and install QEMU x86_64." >&2
        exit 2
    }
done
mkdir -p codelab/build
make -C codelab/starter minimal_resmgr
secpolcompile -o codelab/build/resource_manager.secpol.bin codelab/starter/resource_manager.secpol
(cd codelab && mkifs resource_manager.ifs.in build/resource_manager.ifs)
bash harness/run_qemu.sh codelab/build/resource_manager.ifs codelab/build/resource_manager.log 60
python3 - <<'PY'
import re
from pathlib import Path
log = Path("codelab/build/resource_manager.log").read_text(encoding="utf-8", errors="replace")
checks = {
    "authorized attach": re.search(r"ATTACH=ALLOW path=/dev/codelab_resmgr_allowed\b", log),
    "persistent service": re.search(r"RESOURCE_MANAGER=READY path=/dev/codelab_resmgr_allowed\b", log),
    "policy-denied attach": re.search(r"ATTACH=DENIED path=/dev/codelab_resmgr_denied\b.*errno=13\b", log),
    "completion marker": "=== SECPOL_AUDIT_DONE ===" in log,
}
for label, ok in checks.items():
    print(f"{'PASS' if ok else 'FAIL'}: {label}")
if not all(checks.values()):
    raise SystemExit("Resource-manager QEMU exercise did not meet every expected condition.")
PY
echo "RESOURCE_MANAGER_QEMU: PASS"
