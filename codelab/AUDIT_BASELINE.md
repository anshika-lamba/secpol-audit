# Codelab implementation audit

Audit baseline: `main` at `fcdc5b2137af67c24a2098820c114750684589a5` (2026-12-01).

This document distinguishes source-level inspection from execution. No QNX command was run by this audit.

## Findings

| Area | Current implementation | What the learner can honestly claim | Gap / action |
|---|---|---|---|
| Clean-machine setup | `codelab/README.md` assumes a pre-installed QNX SDK for live commands. The HTML first lesson creates a Python venv and runs the offline verifier. | Host Python installation and offline replay are documented. | Add a clean host-only path and separate QNX SDK setup/preflight. |
| Resource manager | `codelab/starter/minimal_resmgr.c` calls `secpol_resmgr_attach()` under `__QNXNTO__`; non-QNX builds print “Host syntax-check build only”. | The source has a QNX implementation and a host stub. | The codelab's build command compiles it, but the inspected `qnx_demo/build_blast.ifs.in` does not package or launch this binary. The runtime attachment probes are in `qnx_demo/kprobe.c`, a distinct test harness. No learner-facing real-service allow/deny demonstration is currently wired up. |
| Policy compilation | Starter Makefile compiles `vulnerable.secpol` and `fixed.secpol` with `secpolcompile`. | Build rules exist. | Compilation alone does not prove the policy was used in a booted image. |
| Static audit | Codelab runs `secpol-audit check` and `blast`; CI has CLI and regression coverage. | Static graph findings and evidence parsing are host-testable. | Keep static predictions distinct from target observations. |
| Runtime probes | `qnx_demo/kprobe.c` probes `settypeid`, `channel_connect`, and fresh-path `secpol_resmgr_attach()`. The blast IFS starts `kprobe`, `can_server`, and `secpol_sentry`. | The independent probe harness and observer have committed QNX evidence. | This is not the same as launching `minimal_resmgr.c` as a long-running resource manager service. |
| Kernel telemetry | `secpol_sentry` consumes `libsecpolev` events; committed logs and CI validate PID-correlated records and counters. | Committed historical captures can be replayed and verified; CI includes a QNX/QEMU job. | A local offline replay is not a fresh QNX boot. Preserve capture provenance and report run-specific outcomes. |
| Remediation | `secpol_audit/remediate.py` implements deterministic weighted min-cut, deterministic policy rewrite, diff output, and static re-verification. CI exercises `secpol-audit fix ... --out ...`. | Automated remediation exists and is host-tested. | The codelab Step 6 instead points to the hand-authored `codelab/starter/fixed.secpol`. It does not compile and boot the exact generated output. |
| Fixed-policy runtime | Existing M0/M3 QEMU evidence and CI jobs cover known fixtures; codelab commands build the fixed fixture image. | Historical vulnerable/fixed captures support the documented comparison. | They do not establish that the current automated min-cut output was compiled and booted. |
| Independent challenge | Challenge uses a separate `web_ui_t -> logger_helper_t -> sensor_hal_t` chain. | It tests discovery of an indirect escalation. | Existing solution deletes the web UI's `settypeid` ability wholesale; the exercise does not currently score minimality, preserved required functionality, or runtime validation. |
| Evidence taxonomy | Three evidence classes are named in the README and UI. | Static, syscall-only, and correlated evidence are distinguished. | Add a deliberate dropped/missing-event case and explicitly teach that absence of an event is not proof of denial. |

## Source files inspected

- `codelab/README.md`
- `docs/codelab/index.html`
- `codelab/starter/Makefile`
- `codelab/starter/minimal_resmgr.c`
- `codelab/starter/vulnerable.secpol`
- `codelab/starter/fixed.secpol`
- `codelab/starter/challenge.secpol`
- `codelab/starter/challenge_solution.secpol`
- `qnx_demo/build_blast.ifs.in`
- `qnx_demo/kprobe.c` (source identified through repository search)
- `harness/verify_offline.py`
- `harness/run_qemu.sh`
- `secpol_audit/remediate.py`
- `.github/workflows/ci.yml`
- `.github/workflows/qemu-sentry.yml`

## Validation status for this audit

| Check | Status | Reason |
|---|---|---|
| Source inspection | PASS | Files above were retrieved from the repository baseline. |
| Host test suite | NOT RUN | This audit session used GitHub source access; it did not execute a checkout. |
| QNX SDP 8.0 compile | NOT RUN | No QNX SDK is available in this execution environment. |
| QNX QEMU boot | NOT RUN | No target boot was performed in this execution environment. |
| Fresh PID-correlated telemetry | NOT RUN | Historical logs exist, but no fresh capture was generated here. |
| Generated min-cut policy compiled and booted | NOT RUN | The existing codelab uses the checked-in fixed fixture instead. |
| Real `minimal_resmgr` packaged/launched | NOT RUN | The current inspected blast IFS does not package or launch it. |

## Required acceptance criteria for the next implementation pass

1. A separate IFS target must package and launch `minimal_resmgr` under a declared QNX security type; test both a permitted and a policy-denied attachment on fresh pathnames.
2. The automated-remediation lesson must run `secpol-audit fix` on the codelab vulnerable policy, preserve the exact generated file, show its diff/cut explanation, compile that file, place that compiled binary in an IFS, boot it, and repeat the same attack.
3. The generated-policy QEMU result must include the exact policy/image/log hashes and PID-correlated event records; no substitution with `fixed.secpol` is allowed.
4. A challenge grader must check zero escalation paths plus preservation of specified required channel-connect functionality and compare repair cost/changed rules against an independently computed minimum.
5. An evidence-lab fixture must model an intentionally dropped/missing event and require the learner to classify it as incomplete/unobservable, not denied.
6. Every command must be tagged as host-only, offline replay, or live QNX/QEMU. Historical logs must remain visibly labeled as historical.


## Follow-up implementation — WS8.4 (2026-12-04)

The resource-manager gap identified above now has an implementation proposal on branch `codelab/ws8-4-live-resmgr-service`:

- A dedicated `resmgr_demo.ifs.in` pushes a purpose-built policy and launches `minimal_resmgr` under `codelab_resmgr_allow_t`.
- The allowed resource manager remains in its dispatch loop; a separate `codelab_probe_t` process opens its pathname.
- A second instance under `codelab_resmgr_deny_t` attempts a different pathname without `allow_attach`; the verifier requires `EACCES` (errno 13), not a path-collision result.
- `make qemu-codelab-resmgr` builds, boots, and verifies the sequence. The QNX workflow also runs it and adds its log, IFS, and compiled policy to the signed-run provenance inventory.

**Validation status at branch creation:** host verifier tests are included in the normal pytest suite; the QNX compiler, mkifs build, and live QEMU run remain pending the workflow execution. Do not describe the resource-manager runtime gap as closed until that live QNX job passes and the resulting log shows the required three-record sequence.


## Post-baseline disposition — Run 48 (2026-12-04)

The findings table above is a **frozen 2026-12-01 source-inspection snapshot**. It is not a description of the current implementation. The following later work supersedes several of its pending actions:

| Baseline area | Current disposition | Evidence boundary |
|---|---|---|
| Clean-machine route | A host/offline route and a separate QNX SDP 8.0 preflight are now documented in `codelab/README.md` and the HTML codelab. | Host replay does not boot QNX. |
| Persistent resource manager | A dedicated IFS target now launches `minimal_resmgr`; the verifier requires allowed attach, a separate client open, then denied attach with `EACCES`. Run 48's QNX workflow artifact bundle contains `codelab_resmgr.log`. | The exact Run 48 resource-manager log is committed at `evidence/qemu_logs/codelab_resmgr.log`; its SHA-256 matches the unchanged canonical index. The secpolgenerate log is retained as `evidence/secpolgen/secpolgen_capture.log.gz` and is decompressed by the replay verifier before comparison with the original uncompressed SHA-256 in the index. Both source files remain available in the [Run 48 workflow artifacts](https://github.com/anshika-lamba/secpol-audit/actions/runs/47307920248). |
| Exact generated remediation | The remediation engine's own M3 output was compiled and booted; the Run 48 verifier checks byte identity, zero residual paths, direct denial, first-hop success, second-hop `EPERM`, and PID lineage. | QNX Neutrino 8.0 under QEMU x86_64 TCG; not physical hardware. See [the generated-policy evidence contract](../docs/ENGINE_FIX_EVIDENCE.md). |
| Independent challenge | A focused semantic grader now checks zero residual escalation and required challenge invariants, including preserved UI-to-helper channel connectivity. | It is an exercise grader, not general policy equivalence or live QNX proof. |
| Incomplete evidence | CI exercises an alert-only sentry fixture and requires it to remain incomplete rather than upgrading it to a correlated escalation observation. | This is automated fixture coverage, not an independent learner's live dropped-event experiment. |
| Independent learner usability | **NOT YET RUN.** The separate protocol remains the required record for an uncoached non-author test. | Do not claim independent human validation from author rehearsal or CI. |

The WS8.4 section below records what was proposed at branch creation. Its pending-at-creation wording is historical; the successful Run 48 artifact is the later target-side evidence. The resource-manager log is committed byte-for-byte, and the secpolgenerate log is committed in gzip form with its decompressed bytes checked against the canonical digest. Five older log files remain in their historical locations, but their bytes differ from Run 48. Their exact original bytes are now retained in `evidence/run_48/indexed-logs.tar.xz`; the verifier chooses a representation only when its uncompressed bytes match the existing canonical digest, and the blast analyzer consumes those same verified bytes. The canonical Run 48 index is unchanged. No independent learner test is claimed.
