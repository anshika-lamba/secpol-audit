#!/usr/bin/env bash
# Generate a min-cut policy, compile that exact file, build and boot its IFS.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
QNX_ENV_FILE="${QNX_ENV:-$HOME/qnx800/qnxsdp-env.sh}"
if [[ -r "$QNX_ENV_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$QNX_ENV_FILE"
fi
for tool in qcc secpolcompile mkifs qemu-system-x86_64 secpol-audit; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "NOT RUN: $tool unavailable; source QNX SDP 8.0 and install the project." >&2
        exit 2
    }
done
mkdir -p codelab/build
make -C qnx_demo blast-binaries
# Generate from the vulnerable input. The committed fixed.secpol is not used.
secpol-audit fix qnx_demo/mutants/M3_blast_escalate.secpol \
    --out codelab/build/generated_fixed.secpol \
    --format json > codelab/build/mincut.json
python3 - <<'PY'
import json
from pathlib import Path
r = json.loads(Path("codelab/build/mincut.json").read_text(encoding="utf-8"))
assert r["before_escalation_chains"] > 0, r
assert r["after_escalation_chains"] == 0 and r["verified_zero_escalation"], r
assert r["cut_edges"] and r["preserved_review_edges"] > 0, r
print(f"Min-cut: {r['before_escalation_chains']} -> {r['after_escalation_chains']} chains; weight={r['total_cut_weight']}")
for edge in r["cut_edges"]:
    print(f"  CUT {edge['source']} -> {edge['target']} ({','.join(edge['kinds'])}, weight={edge['weight']})")
print(f"Preserved REVIEW_ONLY edges: {r['preserved_review_edges']}")
PY
diff_rc=0
diff -u qnx_demo/mutants/M3_blast_escalate.secpol codelab/build/generated_fixed.secpol \
    > codelab/build/generated_fixed.diff || diff_rc=$?
if [[ "$diff_rc" -gt 1 ]]; then
    echo "ERROR: diff failed." >&2
    exit "$diff_rc"
fi
test -s codelab/build/generated_fixed.diff
secpol-audit check codelab/build/generated_fixed.secpol --no-secpolcompile
secpolcompile -o qnx_demo/build/codelab_generated_fixed.secpol.bin codelab/build/generated_fixed.secpol
(
    cd qnx_demo
    sed -e 's|@SECPOL_BIN@|build/codelab_generated_fixed.secpol.bin|g' \
        -e 's|@MUTANT_NAME@|codelab_generated_fixed|g' \
        build_blast.ifs.in > build/codelab_generated_fixed.build
    mkifs build/codelab_generated_fixed.build build/codelab_generated_fixed.ifs
)
bash harness/run_qemu.sh qnx_demo/build/codelab_generated_fixed.ifs qnx_demo/build/codelab_generated_fixed.log 60
secpol-audit blast codelab/build/generated_fixed.secpol \
    --ifs qnx_demo/build/codelab_generated_fixed.build \
    --expected-probes-file qnx_demo/blast_expected_probes.json \
    --log qnx_demo/build/codelab_generated_fixed.log \
    --completeness-out codelab/build/generated_fixed_completeness.json \
    | tee codelab/build/generated_fixed_blast.txt
python3 - <<'PY'
import json
import re
from pathlib import Path
log = Path("qnx_demo/build/codelab_generated_fixed.log").read_text(encoding="utf-8", errors="replace")
summary = Path("codelab/build/generated_fixed_blast.txt").read_text(encoding="utf-8", errors="replace")
comp = json.loads(Path("codelab/build/generated_fixed_completeness.json").read_text(encoding="utf-8"))
assert comp["result"] == "COMPLETE", comp
assert comp["probes_total"] == 12 and comp["probes_completed"] == 12, comp
assert comp["kernel_events_correlated"] == 12 and comp["unobservable_operations"] == 0, comp
assert comp["mismatches"] == 0 and comp["dropped_events"] == 0, comp
assert comp.get("kernel_policy_id", 0) > 0, comp
assert re.search(r"Evidence Completeness:\s+COMPLETE", summary), summary
records = [json.loads(line.split(":", 1)[1]) for line in log.splitlines() if line.startswith("KPROBE_JSON:")]
first_hop = [r for r in records if r.get("origin") == "ivi_ui_t" and r.get("op") == "settypeid" and r.get("target") == "diag_helper_t"]
assert len(first_hop) == 1 and first_hop[0].get("outcome") == "DENY", first_hop
assert first_hop[0].get("errno") == 1, first_hop
assert not any(r.get("origin") == "diag_helper_t" and r.get("op") == "settypeid" and r.get("target") == "can_hal_t" and r.get("outcome") == "ALLOW" for r in records), records
print("GENERATED_POLICY_QEMU: PASS")
print("  Exact min-cut output compiled with secpolcompile and packed by mkifs")
print("  Fresh QEMU boot; same first-hop attack denied (EPERM)")
print("  12/12 kernel events correlated; dropped=0; positive kernel policy ID")
PY
