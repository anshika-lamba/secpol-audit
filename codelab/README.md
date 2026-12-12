# From QNX Security Policy to Runtime Proof: Locking Down and Auditing a Resource Manager

**Estimated time:** 35–50 minutes for the guided path; allow extra time for a local QNX SDK/QEMU setup.  
**Audience:** systems programmers who can use a shell and read C and policy rules.  
**Outcome:** distinguish a static prediction from a syscall probe and a PID-correlated QNX kernel event; exercise a real resource manager; inspect a two-hop policy path; and validate the remediation engine's exact generated policy in QNX 8.0 QEMU.

> **Start here:** Read [the learner map](LEARNER_MAP.md) before running commands. It explains which experiments are independent, which evidence is historical, and what each step actually proves. The [implementation audit](AUDIT_BASELINE.md) records source-inspection findings and execution limits. The interactive [HTML codelab](../docs/codelab/index.html) is the browser-based companion. Use the [independent learner test protocol](INDEPENDENT_LEARNER_TEST.md) before claiming external reproducibility.

## Choose your execution route

**Both routes require a local terminal.** “Host / offline” does not mean browser-only or click-through: Route A runs Python commands on your computer, but does not need a QNX SDK, QNX VM, or QEMU.

| Route | What you need | What it proves |
|---|---|---|
| **Route A — Host / offline (local terminal)** | Git, Python 3.10+ and the project dependencies | Replays committed evidence, verifies the historical resource-manager capture, and runs static analysis/grading. It does not boot QNX. |
| **Route B — Live QNX 8.0 QEMU** | QNX SDP 8.0 and a valid license, plus `qcc`, `secpolcompile`, `mkifs` and `qemu-system-x86_64` | Builds and boots the documented QNX images; produces fresh run-specific output. |
| **Optional host C stub** | GCC or compatible host compiler | Compiles a non-QNX stub only. It is not a resource-manager runtime test and is not needed to complete Route A. |

For Route A, clone the repository and run these commands in your local terminal:

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python3 harness/verify_offline.py
```

### Installing the optional live-QNX prerequisites (Linux Mint / Ubuntu)

Route A does **not** need any of these packages or a QNX licence. Install these only if you intend to perform a fresh QEMU boot.

1. Install QEMU from the Linux distribution repositories:

```bash
sudo apt update
sudo apt install qemu-system-x86
qemu-system-x86_64 --version
```

2. Obtain QNX SDP 8.0 through the [official QNX developer portal](https://www.qnx.com/developers/) and QNX Software Center. Sign in, download/install the SDP 8.0 host package supported by your Linux environment, accept the applicable licence terms, and activate the licence required for your use. QNX SDP is proprietary and is **not** installed by pip or apt. Installation and licence access are subject to QNX's current eligibility and terms.

3. Open a new terminal and source the environment script from the directory where you actually installed the SDK. This example assumes the installation is under `~/qnx800`; change the path if yours differs:

```bash
source ~/qnx800/qnxsdp-env.sh
command -v qcc
command -v secpolcompile
command -v mkifs
command -v qemu-system-x86_64
```

If any QNX command is missing, stop here: the SDK environment is not configured. Do not continue to a live target step. Complete Route A instead, or resolve the SDK installation/licence with QNX documentation/support.

For a live QNX start, after all four commands resolve:

```bash
make qemu-codelab-resmgr
```

The QEMU package is a host emulator; installing it does not install QNX SDP or provide a QNX licence.

Route A is a complete host-side learning route for the static analysis, replay, remediation preview, and challenge. At steps that require a fresh QNX boot, use the clearly labeled historical capture or host-only preview and record the live step as **not run**. Do not treat replay or a host stub as a fresh target observation.

## CLaaT source

A QNX Codelabs/CLaaT-compatible draft is maintained in [`secpol-audit-qnx8.md`](secpol-audit-qnx8.md). It uses the QNX repository metadata fields and per-step `Duration:` headers. It is marked `draft` until a non-author learner test and upstream review are complete.

## Learner journey

1. **Preflight** — establish whether you are running host replay or live QNX/QEMU.
2. **Resource-manager experiment** — Route B launches the live QNX service; Route A verifies the same allow → separate client-open → deny sequence in the committed historical log.
3. **Predict the multi-hop path** — inspect the vulnerable policy and identify the static chain.
4. **Probe and classify** — distinguish policy denial, missing ability, and path collision.
5. **Correlate telemetry** — match probe records to kernel events by PID; understand incomplete evidence.
6. **Explain the remediation** — inspect the cut and the policy diff rather than treating the algorithm as magic.
7. **Boot the exact generated policy** — compile and boot the remediation engine's output, then verify the same attack.
8. **Transfer the skill** — repair the separate challenge while preserving required functionality.

The resource-manager service exercise and the `kprobe`/`secpol_sentry` experiment are **separate experiments**. The challenge is also a separate policy fixture. Do not combine their outputs into one implied execution trace.

## Evidence labels

- **LIVE QNX 8.0 QEMU:** a fresh build/boot performed by the command shown.
- **HISTORICAL QNX 8.0 QEMU REPLAY:** committed output from an earlier run; replaying it does not create a fresh observation.
- **HOST:** static analysis, grading, or local verification without a QNX kernel.
- **HOST STUB:** compilation of a non-QNX fallback; never target evidence.

Evidence states used by the analyzer:
- `STATIC_ONLY`: inferred from policy/IFS inputs.
- `SYSCALL_ONLY_UNOBSERVABLE`: a probe ran but no matching kernel-event witness was available.
- `OBSERVED_AND_CORRELATED`: the probe and kernel event were matched under the documented PID-correlation rules.

**Important:** no event is not proof of denial. Missing, dropped, mismatched, or unobservable events must remain incomplete/unknown—not be upgraded to a denial verdict.

### How to read the three evidence levels

1. **Static prediction:** run `secpol-audit paths qnx_demo/mutants/M3_2hop_escalate.secpol --from ivi_ui_t --max-depth 3`. This reports graph reachability inferred from the policy model. It does not say the path was executed.
2. **Syscall/probe result:** inspect the `KPROBE_JSON` / lineage records in the QEMU serial log and the `SYSCALL_ONLY_UNOBSERVABLE` classification. A probe result without a matching kernel-event witness remains uncorrelated; do not upgrade it to kernel-confirmed evidence.
3. **Kernel-correlated result:** run `secpol-audit verify-events qnx_demo/mutants/M3_2hop_escalate.secpol --log evidence/qemu_logs/M3_sentry_escalate.log`. Inspect the matched PID, policy identity and completeness counters. Only a matched event that passes the verifier's correlation rules is `OBSERVED_AND_CORRELATED`.

Use the same policy and corresponding run log when comparing levels. A missing event is not a deny; a syscall return code by itself is not a kernel-event witness; and a static path is a prediction, not proof of execution.

---
## Step 0 — Preflight

### Route A — HOST / OFFLINE

Run from the repository root in your local terminal:

```bash
python3 harness/verify_offline.py
```

This replays committed QNX 8.0 evidence on your host. It does not launch QNX or collect new target telemetry.

### Route B — LIVE QNX 8.0 QEMU

Only use this route when the QNX SDK and QEMU are installed and configured:

```bash
source ~/qnx800/qnxsdp-env.sh
command -v qcc secpolcompile mkifs qemu-system-x86_64
```

Do not run the live commands below on Route A. At a live-only step, use its explicit host alternative or inspect the linked historical capture, and mark the fresh target run **not run**.

---

## Step 1 — Build and Launch the Actual Resource Manager (Route B: live QNX 8.0 QEMU)

This target is separate from the later `kprobe` harness. It packages and launches `minimal_resmgr` as a long-running service in its own QNX 8.0 x86_64 IFS image. Run this command only on Route B:

```bash
# Requires QNX SDP 8.0 and qemu-system-x86_64.
source ~/qnx800/qnxsdp-env.sh
make qemu-codelab-resmgr
```

The image pushes `codelab/starter/resmgr_demo.secpol`, then performs three distinct checks:

1. `codelab_resmgr_allow_t` starts `minimal_resmgr` and attaches `/dev/codelab_allow`.
2. A separate `codelab_probe_t` process opens that pathname successfully, proving the resource manager remained alive and reachable over IPC.
3. `codelab_resmgr_deny_t` has `pathspace` but no `allow_attach`; its attempt to attach `/dev/codelab_deny` must fail with `EACCES` (errno 13).

The run is accepted only when `harness/verify_codelab_resmgr.py` sees the exact allow → client-open → deny sequence. The QNX workflow runs the same target and verifier. Inspect `evidence/qemu_logs/codelab_resmgr.log`, the compiled policy, and the IFS hashes after a local run.

### Route A — HOST / OFFLINE alternative

Do not run `source ~/qnx800/qnxsdp-env.sh` or `make qemu-codelab-resmgr` on the host route. Instead, validate the committed historical resource-manager capture:

```bash
python3 harness/verify_codelab_resmgr.py evidence/qemu_logs/codelab_resmgr.log
```

Expected output: `CODELAB_RESMGR: PASS`. Then inspect [`evidence/qemu_logs/codelab_resmgr.log`](../evidence/qemu_logs/codelab_resmgr.log) and identify the allowed attach, separate client open, and denied attach. This is verification of a **historical QNX 8.0 QEMU capture**, not a fresh boot or runtime observation on your machine.

The optional GCC stub can be compiled as a host smoke test, but it is not required for Route A and does not test QNX resource-manager behavior.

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

### Build Doctor and remediation preview (host-only)

From the repository root, run:

```bash
python3 -c "import json; from secpol_audit.service import SecpolPlatformService; s=SecpolPlatformService('.'); print(json.dumps(s.run_build_doctor('qnx_demo/build_blast.ifs.in', secpol_path='qnx_demo/mutants/M3_blast_escalate.secpol')['summary'], indent=2))"
secpol-audit fix qnx_demo/mutants/M3_blast_escalate.secpol --patch
```

The service method requires `secpol_path` as a keyword-only argument. The CLI command is `fix` (there is no `remediate` subcommand). The remediation result is a weighted cut preview; do not describe it as a globally proven fewest-edge cut or as proof that all application traffic remains functional.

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

## Step 6 — Generate, Compile, Boot & Verify the Engine's Exact Output

The focused runtime target uses `qnx_demo/mutants/M3_2hop_escalate.secpol` as its source. This is intentional: it is the same policy used by the `M3_engine_fixed` boot recipe and verifier. Do not generate a policy from `codelab/starter/vulnerable.secpol` and then claim the unrelated QEMU image tested it.

### Host-only generation and static check

```bash
secpol-audit fix qnx_demo/mutants/M3_2hop_escalate.secpol \
  --out /tmp/M3_engine_fixed.preview.secpol --patch
secpol-audit check /tmp/M3_engine_fixed.preview.secpol --no-secpolcompile
```

This produces a preview and checks the static graph. It is not target evidence.

### Live QNX 8.0 QEMU x86_64 TCG validation

With QNX SDP 8.0 and QEMU configured:

```bash
source ~/qnx800/qnxsdp-env.sh
make qemu-m3-engine-fixed
```

The target in `qnx_demo/Makefile` performs the complete chain:

1. Runs `secpol-audit fix` against `M3_2hop_escalate.secpol` to create `build/M3_engine_fixed.secpol`.
2. Compiles that exact generated file with `secpolcompile`.
3. Builds an IFS that embeds the resulting compiled policy.
4. Boots the image under QEMU x86_64 TCG.
5. Runs `harness/verify_engine_fix.py` against the generated policy and fresh serial log.

The verifier fails closed unless the booted policy is byte-identical to a fresh remediation-engine output, has zero static escalation paths, and the live log shows direct access denied, hop 1 permitted, hop 2 denied with `EPERM`, and the hop-2 attempt tied to the hop-1 child PID.

Inspect the resulting artifacts and hashes:

```bash
sha256sum qnx_demo/build/M3_engine_fixed.secpol \
  qnx_demo/build/M3_engine_fixed.secpol.bin \
  qnx_demo/build/M3_engine_fixed.ifs \
  evidence/qemu_logs/M3_engine_fixed.log
```

The generated-policy QEMU capture is separate from the historical `M0`/ADAS fixture replay. Do not substitute `codelab/starter/fixed.secpol` or `qnx_demo/mutants/M3_fixed.secpol`: those are hand-authored policies, not the remediation engine output. The QNX workflow also creates a signed build-provenance attestation for the generated policy, compiled binary, IFS and log. See [Remediation-engine QNX evidence](../docs/ENGINE_FIX_EVIDENCE.md).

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

### Automated semantic grader

Work on a copy of `codelab/starter/challenge.secpol`, then grade it:

```bash
python3 codelab/grade_challenge.py codelab/starter/challenge.secpol
python3 codelab/grade_challenge.py /path/to/my-repaired.secpol
python3 codelab/grade_challenge.py codelab/starter/challenge_solution.secpol
```

The vulnerable starter should return exit code 1; the reference solution should return 0. Run the first command on the untouched starter, then copy it to a new file and grade that candidate. Do not edit the only copy of the starter. A candidate is accepted only when it removes the unsafe challenge `settypeid` transitions, has zero static escalation paths, retains all three challenge types, preserves `sensor_hal_t` attachment to `/dev/sensor_hal` and its `nonroot`, `mem_phys` and `pathspace` abilities, and preserves `web_ui_t -> logger_helper_t` channel-connect functionality.

The grader reports actionable reasons for rejection. This is a focused exercise rubric, not a general policy-equivalence proof, QNX compiler acceptance test, or live-runtime proof. It does not require byte identity with the reference solution.

### Final Hands-On Challenge

This is the final graded exercise—not an optional example. The starter is `codelab/starter/challenge.secpol`; the grader is `codelab/grade_challenge.py`; the reference answer is `codelab/starter/challenge_solution.secpol`.

1. Copy the starter to a new working file, for example `cp codelab/starter/challenge.secpol /tmp/my-repaired.secpol`.
2. Run `python3 codelab/grade_challenge.py codelab/starter/challenge.secpol` once. It should report `NOT ACCEPTED`; this confirms that you are starting with the intentionally vulnerable exercise.
3. Inspect the policy and remove the unsafe `web_ui_t -> logger_helper_t -> sensor_hal_t` privilege-transition chain.
4. Preserve all three types, `sensor_hal_t` attachment to `/dev/sensor_hal`, its declared `nonroot`, `mem_phys` and `pathspace` abilities, and the `web_ui_t -> logger_helper_t` channel-connect rule.
5. Grade your candidate: `python3 codelab/grade_challenge.py /tmp/my-repaired.secpol`. A successful result exits `0` and prints `CHALLENGE GRADE: ACCEPTED`.
6. Only after attempting the repair, inspect `codelab/starter/challenge_solution.secpol`. The grader checks the exercise invariants and static paths; it is not a general policy-equivalence proof or QNX compiler/runtime validation.

---

## Troubleshooting

- **`EACCES` vs. `EPERM` vs. `EEXIST`:** `EACCES` (`13`) = policy denied `allow_attach`; `EPERM` (`1`) = missing `pathspace`; `EEXIST` (`17`) = path already occupied (`INCONCLUSIVE`).
- **Missing `SECPOL_TYPE_NAME` flag:** `secpol_posix_spawnattr_settypeid()` requires `SECPOL_TYPE_NAME` when passing a string type name.
- **`dropped=0` with `secpolgenerate`:** `secpolgenerate` saturates trace buffers; `dropped=0` is only meaningful in independent verification boots without `secpolgenerate` active.
- **`libsecpolev` single-consumer limit:** Only one `secpol_sentry` instance can consume `/dev/name/local/_tracelog` at a time.
- **QEMU TCG idle shutdown:** QNX does not power off QEMU after `=== SECPOL_AUDIT_DONE ===`; `harness/run_qemu.sh` treats `timeout` exit `124` as clean completion when `=== SECPOL_AUDIT_DONE ===` is present in the log.
