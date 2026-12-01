# From QNX Security Policy to Runtime Proof: Locking Down and Auditing a Resource Manager

**Estimated time:** 30–45 minutes  
**Learning outcome:** Inspect and host-compile a minimal resource-manager example; use the separate QNX `kprobe`/`secpol_sentry` harness and its committed QNX 8.0 captures to study attachment decisions and PID-correlated telemetry; audit a two-hop escalation chain; and compare vulnerable and hardened policy evidence. **Important scope boundary:** this current codelab does not yet package and launch `minimal_resmgr` as a service in its QEMU image, and its fixed-policy boot uses the checked-in `fixed.secpol` fixture rather than the output of automated min-cut remediation. Those are tracked implementation gaps, not demonstrated outcomes. See [the source/evidence audit](AUDIT_BASELINE.md).

---

## Step 0 — Preflight

Check that QNX SDP 8.0 (`qcc`, `secpolcompile`, `mkifs`) and QEMU `x86_64` are available:

```bash
source ~/qnx800/qnxsdp-env.sh
command -v qcc secpolcompile mkifs qemu-system-x86_64
```

You can also run a 5-minute offline replay on committed QNX 8.0 logs:

```bash
python3 harness/verify_offline.py
```

> **Note:** Offline replay verifies committed artifacts in `evidence/qemu_logs/` and does **not** replace running QNX 8.0 yourself.

---

## Step 1 — Build (compile exercise; not a booted service)

On a machine with QNX SDP 8.0 configured, compile `codelab/starter/minimal_resmgr.c` with `qcc`:

```bash
make -C codelab/starter minimal_resmgr
```

On a host without QNX SDP 8.0, you can only compile and run the non-QNX stub. This does not test `secpol_resmgr_attach()` or QNX policy enforcement:

```bash
gcc -Wall -Wextra -Werror -O2 codelab/starter/minimal_resmgr.c -o /tmp/minimal_resmgr && /tmp/minimal_resmgr
```

---

## Step 2 — Policy

Inspect and compile `codelab/starter/vulnerable.secpol` into `secpol.bin`:

```bash
secpolcompile -o codelab/starter/vulnerable.secpol.bin codelab/starter/vulnerable.secpol
```

Key primitives:
- `type`: declares a security domain (e.g., `ivi_ui_t`, `diag_helper_t`, `can_hal_t`).
- `allow_attach`: authorizes a type to attach a pathname (e.g., `/dev/secpol_probe_allow`).
- `pathspace`: ability required to register paths in the QNX pathname space.
- `settypeid`: allows a process to spawn a child in another security type.
- `channel_connect`: allows IPC message passing between types.

---

## Step 3 — Enforce (separate probe harness)

**Do not confuse this with `minimal_resmgr.c`.** The boot image runs `qnx_demo/kprobe.c`, a short-lived probe program; it does not launch the starter resource manager as a persistent service. `qnx_demo/kprobe.c` exercises `secpol_resmgr_attach()` on isolated, previously unused paths:
- **Positive (`audit_reader_t` -> `/dev/secpol_probe_allow`):** has `pathspace` + `allow_attach`.
- **Negative (`ivi_ui_t` -> `/dev/secpol_probe_deny_ivi_ui_t`):** has `noinherit pathspace` but NO `allow_attach`.

Verbatim output from `evidence/blast/M3_blast_escalate.log`:

```text
KPROBE_JSON:{"origin":"audit_reader_t","op":"allow_attach","target":"/dev/secpol_probe_allow","path":"/dev/secpol_probe_allow","target_id":null,"pid":40964,"ret":0,"outcome":"ALLOW","errno":0,"errno_name":"OK","stage":"resmgr_attach"}
KPROBE_JSON:{"origin":"ivi_ui_t","op":"allow_attach","target":"/dev/secpol_probe_deny_ivi_ui_t","path":"/dev/secpol_probe_deny_ivi_ui_t","target_id":null,"pid":16388,"ret":-1,"outcome":"DENY","errno":13,"errno_name":"EACCES","stage":"resmgr_attach"}
```

**Knowledge check:** Why does `errno=13` (`EACCES`) differ from `errno=1` (`EPERM`) and `errno=17` (`EEXIST`)?
- `EACCES` (`13`): Security policy denied `allow_attach` (`DENY_POLICY`).
- `EPERM` (`1`): Missing `pathspace` ability (`DENY_ABILITY`).
- `EEXIST` (`17`): Pathname already occupied (`INCONCLUSIVE` / `PATH_COLLISION`, never `DENY`).

---

## Step 4 — Observe

Run `secpol_sentry` (`libsecpolev` via `secpolev_wait_event()` + `secpolev_get_pid()`) in an independent verification boot (no `secpolgenerate` active, so `dropped=0` is meaningful):

```bash
make -C qnx_demo blast-images
make qemu-blast
```

Verbatim stats from `evidence/qemu_logs/M3_sentry_escalate.log`:

```text
SECPOLEV_STATS: ok=327 denied=2 dropped=0
```

---

## Step 5 — Audit

Run `secpol-audit check` and `secpol-audit blast` on the vulnerable policy + serial log:

```bash
secpol-audit check codelab/starter/vulnerable.secpol
secpol-audit blast qnx_demo/mutants/M3_blast_escalate.secpol \
  --ifs qnx_demo/build_blast.ifs.in \
  --log evidence/blast/M3_blast_escalate.log \
  --expected-probes-file qnx_demo/blast_expected_probes.json
```

This audits the committed QNX 8.0 QEMU TCG capture and runs on any machine (expect `Evidence Completeness: COMPLETE (probes=12/12 ...)`, exit code 1 because the vulnerable policy contains an escalation chain). If you ran Step 4 yourself, substitute your fresh log: `--log qnx_demo/build/blast/M3_blast_escalate.log`.

`secpol-audit` separates three evidence states:
- `STATIC_ONLY`: predicted from `.secpol`, not probed on target.
- `SYSCALL_ONLY_UNOBSERVABLE`: probed by `kprobe.c`, no `libsecpolev` witness.
- `OBSERVED_AND_CORRELATED`: matched 1-to-1 by PID to `SECPOLEV_JSON:`.

Verbatim two-hop lineage from `evidence/qemu_logs/M3_sentry_escalate.log`:

```text
HOP1_SPAWN=OK child_pid=20485
LINEAGE_HOP1:{"parent_pid":16388,"child_pid":20485,"origin_type":"ivi_ui_t","requested_target_type":"diag_helper_t","outcome":"OK","errno":0}
HOP2_SPAWN=OK child_pid=20486
LINEAGE_HOP2:{"parent_pid":20485,"child_pid":20486,"origin_type":"diag_helper_t","requested_target_type":"can_hal_t","outcome":"OK","errno":0}
HOP2_RESULT=GRANTED coid=1073741825
```

Explore the [Policy Assurance Workbench](../docs/workbench.html) and the [standalone Before/After Blast-Radius Explorer](../docs/blast-explorer.html).

---

## Step 6 — Remediate (checked-in fixture path; not automated min-cut output)

This existing path compiles the hand-authored `codelab/starter/fixed.secpol` fixture. It is useful for learning the intended hardened state, but it does **not** demonstrate the output of `secpol-audit fix`. The repository's automated weighted minimum-cut remediation is host-tested separately; CI exercises it with `secpol-audit fix ... --out ...`. To inspect that functionality on the vulnerable starter policy, run:

```bash
secpol-audit fix codelab/starter/vulnerable.secpol \
  --out /tmp/vulnerable.fixed.generated.secpol --patch
secpol-audit check /tmp/vulnerable.fixed.generated.secpol
```

Review the generated diff and static result. Do not claim this generated policy has been compiled or booted until you perform the QNX build and QEMU validation yourself. The checked-in fixture path below remains a separate historical demonstration. The starter fixed policy intentionally includes support types and permissions for the existing blast IFS while omitting the unsafe `ivi_ui_t -> diag_helper_t` transition.

From the repository root, after sourcing QNX SDP 8.0:

```bash
make -C qnx_demo blast-binaries
cd qnx_demo
secpolcompile -o build/codelab_fixed.secpol.bin ../codelab/starter/fixed.secpol
sed -e 's|@SECPOL_BIN@|build/codelab_fixed.secpol.bin|g' -e 's|@MUTANT_NAME@|codelab_fixed|g' build_blast.ifs.in > build/codelab_fixed.build
mkifs build/codelab_fixed.build build/codelab_fixed.ifs
cd ..
bash harness/run_qemu.sh qnx_demo/build/codelab_fixed.ifs qnx_demo/build/codelab_fixed.log 60
secpol-audit blast codelab/starter/fixed.secpol \
  --ifs qnx_demo/build/codelab_fixed.build \
  --log qnx_demo/build/codelab_fixed.log \
  --expected-probes-file qnx_demo/blast_expected_probes.json
```

The audit command should report no M3-style escalation. `COMPLETE` requires the active nonzero `SECPOLEV_POLICY_ID`, the final post-marker stats record, PID-correlated witnesses for every scheduled probe, and exact equality between the parsed IFS schedule and the expected-probes manifest. A capture missing any of those remains `PARTIAL` by design.

---

## Step 7 — Verify & Hands-On Challenge (committed historical evidence)

The following is a committed historical QNX 8.0 QEMU capture, not a fresh boot from this tutorial run. Under the fixed policy (`M0`), the identical attack was blocked at Hop 1 (`evidence/qemu_logs/M0_sentry_clean.log`):

```text
DIRECT_RESULT=DENIED errno=1 (Operation not permitted)
HOP1_SPAWN=DENIED errno=1 (Operation not permitted)
LINEAGE_HOP1:{"parent_pid":16388,"child_pid":-1,"origin_type":"ivi_ui_t","requested_target_type":"diag_helper_t","outcome":"DENIED","errno":1}
SECPOLEV_STATS: ok=278 denied=3 dropped=0
```

| State | `ivi_ui_t -> diag_helper_t` | `diag_helper_t -> can_hal_t` | `HOP2_RESULT` |
| :--- | :--- | :--- | :--- |
| **Before (`M3`)** | `OK` (`pid=16388 -> 20485`) | `OK` (`pid=20485 -> 20486`) | `GRANTED` |
| **After (`M0`)** | `DENIED` (`errno=1`, `child_pid=-1`) | Not reached | Blocked |

### Hands-On Challenge
1. Run `secpol-audit check codelab/starter/challenge.secpol` to find the indirect escalation chain.
2. Fix `codelab/starter/challenge.secpol` and re-run `secpol-audit check` until it exits `0`.
3. Compare your fix against `codelab/starter/challenge_solution.secpol`.

---

## Troubleshooting

- **`EACCES` vs. `EPERM` vs. `EEXIST`:** `EACCES` (`13`) = policy denied `allow_attach`; `EPERM` (`1`) = missing `pathspace`; `EEXIST` (`17`) = path already occupied (`INCONCLUSIVE`).
- **Missing `SECPOL_TYPE_NAME` flag:** `secpol_posix_spawnattr_settypeid()` requires `SECPOL_TYPE_NAME` when passing a string type name.
- **`dropped=0` with `secpolgenerate`:** `secpolgenerate` saturates trace buffers; `dropped=0` is only meaningful in independent verification boots without `secpolgenerate` active.
- **`libsecpolev` single-consumer limit:** Only one `secpol_sentry` instance can consume `/dev/name/local/_tracelog` at a time.
- **QEMU TCG idle shutdown:** QNX does not power off QEMU after `=== SECPOL_AUDIT_DONE ===`; `harness/run_qemu.sh` treats `timeout` exit `124` as clean completion when `=== SECPOL_AUDIT_DONE ===` is present in the log.
