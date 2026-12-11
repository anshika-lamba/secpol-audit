# secpol-audit — From QNX Security Policy to Correlated Runtime Evidence

## One-line summary

A deterministic QNX Neutrino 8.0 security-policy auditor that traces transitive privilege paths, verifies selected operations with independent target-side probes, and correlates those results with PID-attributed kernel security events.

**The demonstrated result:** the separate M3 sentry lineage capture ([`M3_sentry_escalate.log`](https://github.com/anshika-lamba/secpol-audit/blob/main/evidence/qemu_logs/M3_sentry_escalate.log)) records a successful process chain `16388 → 20485 → 20486` across two `settypeid` transitions, followed by `HOP2_RESULT=GRANTED`. The separate M0 sentry capture ([`M0_sentry_clean.log`](https://github.com/anshika-lamba/secpol-audit/blob/main/evidence/qemu_logs/M0_sentry_clean.log)) records the first transition denied with `EPERM` and no child process. The 12-probe completeness results below belong to the separate M3/M0 Blast capture set; they are not counts for the sentry lineage logs. All target captures are QNX Neutrino 8.0 QEMU x86_64 TCG results, not physical-hardware measurements.

## Latest canonical QNX evidence: Run 54

The latest canonical target capture is [Run 54](https://github.com/anshika-lamba/secpol-audit/actions/runs/48700070161), captured on December 11, 2026 from source commit [99f64f6](https://github.com/anshika-lamba/secpol-audit/commit/99f64f69874c69d0a936ece4524960cbefcbea3b). GitHub Actions records Run 54 as a `push` event on `main`, matching the workflow path filters; the same workflow also supports manual dispatch. The root [evidence manifest](../evidence/MANIFEST.json) points to the [Run 54 artifact index](../evidence/run_54/ARTIFACT_INDEX.json).

Run 54 completed the QNX-enabled workflow successfully. Its committed artifact index records:
- A live QNX 8.0 oracle comparison covering 10 `secpolcompile` cases and 49 `mkifs` cases, with 14 conservative rejections and zero silent disagreements, parser crashes or `mkifs` execution errors.
- The engine-generated remediation policy compiled and booted. `ENGINE-FIX VALIDATION: PASS`: direct access denied, first hop allowed, and second hop denied with `EPERM`; the second-hop attempt came from the first-hop child process.
- Independent M0/M3 blast probe schedules and vulnerable/fixed ADAS 12-type policy-model captures.
- A QNX resource-manager codelab exercise and a stock `secpolgenerate` capture.
- SHA-256 digests for source policies, compiled policy binaries, boot images, logs, and the artifact archives.

The workflow created GitHub-signed build-provenance attestations for the provenance manifest and QNX oracle receipt; Run 54's log records successful `gh attestation verify` checks. See the [Run 54 workflow](https://github.com/anshika-lamba/secpol-audit/actions/runs/48700070161) and [artifact index](../evidence/run_54/ARTIFACT_INDEX.json) for the exact subjects, hashes and downloadable artifacts.

**Scope remains narrow:** Run 54 is QNX Neutrino 8.0 under QEMU x86_64 TCG, not a physical-hardware run. AArch64 was cross-compiled only, not booted. The ADAS fixture is a 12-type policy model, not twelve independent production services. `COMPLETE` applies only to each declared probe schedule and correlation contract; it does not mean the vulnerable policy is secure. GitHub Actions artifacts are temporary and expire March 11, 2027.

## Run 56: latest successful workflow validation

[Run 56](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522) completed successfully on December 11, 2026, from merge commit [e7ed7fb](https://github.com/anshika-lamba/secpol-audit/commit/e7ed7fbf22bb46edfe1d2142741d94d5d50dd759). This is the latest successful QNX workflow validation. Its durable metadata index is committed at [`evidence/run_56/`](../evidence/run_56/), including the seven Actions artifact IDs, archive digests and expiry dates. The ZIP payloads and extracted raw logs/images are not committed; the bundles remain Actions-hosted and temporary. **Run 54 remains the latest committed canonical raw evidence index** at [`evidence/run_54/ARTIFACT_INDEX.json`](../evidence/run_54/ARTIFACT_INDEX.json).

The Run 56 job logs and verifier output establish the following:

- **Engine-generated remediation:** `ENGINE-FIX VALIDATION: PASS`. The verifier checks that the booted policy is byte-identical to fresh remediation-engine output, that static analysis finds zero residual escalation paths, and that the live QEMU log records direct denial, an allowed first hop, a second-hop `EPERM` denial, and PID lineage tying the second-hop attempt to the first-hop child.
- **Pinned Prudence-Rover policy:** `PRUDENCE_POLICY_RUNTIME_AUDIT: PASS`. Supervisor-to-motor and supervisor-to-rover-I/O paths were allowed; AI-to-motor type transition and motor resource-manager attach were denied with `EPERM`.
- **Codelab resource manager:** runtime exercise passed.
- **Independent blast verification:** passed.
- **ADAS policy model:** 16/16 scheduled probes completed and completeness/`kernel_policy_id` checks passed. Some relationships are explicitly `STATIC_ONLY`; they were not runtime-probed. This is a 12-type policy model, not twelve production services.
- **Stock `secpolgenerate` and `libsecpolev`:** capture and log verification passed.
- **Provenance:** receipt verified for 11 images, 10 compiled policies and 9 logs. GitHub-signed provenance attestation: [Run 56 provenance attestation](https://github.com/anshika-lamba/secpol-audit/attestations/79704083). The workflow also created and verified an attestation for the live oracle receipt.

The run's target scope is QNX Neutrino 8.0 under QEMU x86_64 TCG. AArch64 was cross-compiled, not boot-tested. These results do not establish physical-hardware behaviour, universal policy safety, or compromise of a real vehicle. The browser graph remains a visualization of policy analysis and captured evidence, not a live kernel graph. Remediation remains a reviewable proposal, not automatic production deployment.

For reproducibility, use the [Run 56 workflow page](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522) to download the run-specific artifact bundles. GitHub Actions artifacts are temporary and should not be treated as permanent repository evidence.

## The problem

QNX security policy is distributed across security types, abilities, type-transition rules, boot-image configuration, and resource-manager attachment permissions. Reviewing one declaration at a time can miss the effect of composing those declarations across multiple processes. A UI-facing domain may be allowed to spawn an intermediate helper, which can then transition into a type with hardware-facing abilities or a privileged resource-manager path.

There is a second problem: a static finding is a prediction about what the policy permits. It does not establish that a transition was attempted or accepted on a running target. A syscall return code provides a stronger observation, but without correlating it to the kernel's security-event stream, it is still only one side of the evidence.

The engineering question this project addresses is therefore narrow and testable:

> Can a QNX engineer follow a suspected multi-hop privilege path from policy source to target-side operation results and independent kernel evidence, then verify that a proposed policy change blocks the same path?

## What we built

`secpol-audit` is a host-side Python analyzer paired with small QNX-native C probes and an event-capture process. It is not an agent that edits a system policy automatically. The workflow is deterministic and inspectable:

1. Parse `.secpol` and `.ifs` inputs; build a type-transition and boot-wiring model.
2. Enumerate transitive escalation paths and relevant resource-manager attachment relationships.
3. Generate or consume an explicit expected-probe schedule.
4. On QNX 8.0, execute independent syscall probes and emit structured `KPROBE_JSON` records.
5. Capture `libsecpolev` events through `secpol_sentry.c` and correlate the events to probe PIDs.
6. Report each relationship as static-only, syscall-only/unobservable, or observed-and-correlated.
7. Compute a weighted minimum-cut remediation preview, inspect the diff, and compare the vulnerable and hardened captures.

The package also contains Build Doctor diagnostics, SARIF output, target-inventory parsing, wait-for graph analysis, deterministic replay helpers, a hash-chained build witness, a read-only MCP interface, a terminal snapshot, a VS Code extension source tree, and a browser workbench. These are supporting surfaces around the central policy-to-evidence workflow, not substitutes for it.

## What is different about the evidence model

The product keeps three evidence layers explicit:

- **Static reachability (`STATIC_ONLY`).** A relation follows from the parsed policy and graph model. No runtime execution is implied.
- **Syscall outcome (`SYSCALL_ONLY_UNOBSERVABLE` when no witness is correlated).** A target-side probe reports an operation result and errno. Inconclusive environmental outcomes are not re-labelled as policy denials.
- **PID-correlated kernel event (`OBSERVED_AND_CORRELATED`).** The `KPROBE_JSON` record is matched against a `SECPOLEV_JSON` security event by PID. The two-hop lineage records additionally carry parent and child PIDs so the process transition can be followed.

This distinction is part of the implementation, not only a UI convention. The verifier also applies fail-closed rules to probe manifests, IFS schedules, policy IDs, terminal statistics, duplicate records, and event completeness. A missing or malformed record prevents a capture from being called complete.

## Demonstration: a two-hop transition

The core demonstration models this path:

```text
ivi_ui_t  --settypeid-->  diag_helper_t  --settypeid-->  can_hal_t
```

In the vulnerable M3 QNX 8.0 QEMU run, the committed lineage records report both spawns as successful. The second process reaches `can_hal_t` and the log records `HOP2_RESULT=GRANTED` for `can_ctrl`.

Two distinct hardened captures matter here. The M0 sentry-clean capture denies the first transition with `EPERM`; separately, Run 56's engine-generated remediation validation boots and allows the first hop but denies the second hop with `EPERM` from the child process. Do not conflate the M0 sentry capture with the engine-generated fixed-policy validation. The dashboard lets a reviewer inspect each evidence source rather than relying on a single success/failure badge.

## Measured capture results

All figures below refer to committed QNX Neutrino 8.0 captures under QEMU x86_64 TCG. They are not physical-hardware measurements.

| Scenario | Expected probes | Completed | PID-correlated kernel events | Dropped | Mismatches | Completeness |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| M3 Blast · independent edge probes | 12 | 12 | 12 | 0 | 0 | `COMPLETE` |
| M0 Blast · independent edge schedule | 12 | 12 | 12 | 0 | 0 | `COMPLETE` |
| ADAS 12-type policy model, vulnerable | 16 | 16 | 16 | 0 | 0 | `COMPLETE` |
| ADAS 12-type policy model, fixed | 16 | 16 | 16 | 0 | 0 | `COMPLETE` |

The ADAS fixture is a 12-type policy model and should not be described as twelve independent production services. `COMPLETE` describes the completeness of a capture against its declared schedule and correlation contract. It does not describe the security of the policy: M3 is a complete capture of a vulnerable run.

**Evidence-source distinction:** the two M3 Blast receipts displayed in the workbench are independent per-edge probes from different PIDs (`16388` and `28676`). They establish that both policy edges are permitted when probed separately, but they are not a single-process lineage. The actual parent/child chain is recorded in `M3_sentry_escalate.log`; the blocked first-hop result is recorded in `M0_sentry_clean.log`.

## Remediation result

For the M3 policy model, the weighted minimum-cut preview selects the `diag_helper_t → can_hal_t` transition edge, narrows the associated high-privilege declarations, and reports:

- one escalation chain before the rewrite;
- zero escalation chains after the rewrite in the static model;
- five review-only edges preserved by the remediation pass; and
- a unified diff that is shown for inspection rather than applied automatically.

The M0 QEMU capture is a separate target-side hardened run. It reports 12/12 scheduled probes completed, 12/12 kernel events correlated, zero dropped events, and zero mismatches. The static min-cut result and the M0 runtime evidence support each other, but they are not the same test.

## Reviewer walkthrough

The workbench is designed so a reviewer can challenge the central claim rather than accept a summary badge:

1. **Start on M3 · Vulnerable.** The overview shows the policy path `ivi_ui_t → diag_helper_t → can_hal_t` and the separate Blast probe schedule, including its correlated-event counters.
2. **Distinguish edge probes from lineage.** R-010 and R-011 are independent `settypeid` probes from different PIDs; they show each edge is permitted separately. Open [`M3_sentry_escalate.log`](https://github.com/anshika-lamba/secpol-audit/blob/main/evidence/qemu_logs/M3_sentry_escalate.log) for the actual parent/child chain: `16388 → 20485 → 20486`, with both lineage transitions successful and the second-hop grant.
3. **Switch to M0 · Remediated.** The Blast view shows the first-edge denial. Open [`M0_sentry_clean.log`](https://github.com/anshika-lamba/secpol-audit/blob/main/evidence/qemu_logs/M0_sentry_clean.log) to verify the process-level result: the first transition is denied with `EPERM` and `child_pid=-1`. The Blast capture remains complete against its own declared schedule.
4. **Inspect Remediation.** The weighted cut and unified diff show the proposed source change. The interface is preview-only. The M0 QEMU capture is displayed as an independent hardened run, not as if the preview itself had booted.
5. **Challenge the trust claims.** Build Review retains its heuristic warnings, Target Capture labels unmeasured fields as unavailable, and Evidence Chain shows `NOT_REVIEWED` even though the hash chain validates.

This sequence makes the policy-edge probes and process-lineage evidence separately falsifiable while keeping the known limits visible in the interface.

## Engineering implementation

- **Host analyzer:** Python 3.10+, standard-library core, deterministic parsers and graph algorithms.
- **Target probes:** QNX C program exercises policy-sensitive operations, including `settypeid`, `channel_connect`, and `secpol_resmgr_attach()` on fresh paths.
- **Kernel observer:** QNX 8.0 `libsecpolev` consumer records event verdicts and process identifiers.
- **Evidence verifier:** joins expected probes, IFS schedules, syscall records, kernel events, policy identifiers, and terminal counters; incomplete captures fail closed.
- **Outputs:** text, JSON, SARIF 2.1.0, standalone HTML/SVG reports, and the offline-first engineering workbench.

## Verification available in the repository

- `pytest -q`: the full host regression suite is run in CI on both Python 3.10 and 3.12. The exact test count is intentionally not hard-coded here because the suite evolves.
- `make verify-offline`: replays the committed QNX evidence against the expected results.
- `make verify-fixtures`: exercises the verifier against synthetic fixture logs; fixtures are labelled as fixtures and are not promoted to live QNX captures.
- Fixed-policy CLI smoke check: `PASS` with zero findings; `secpolcompile` was skipped because QNX SDP 8.0 is not installed in the local review environment.
- `gcc -Wall -Wextra -Werror` host test for the Kprobe specification parser.
- `.github/workflows/ci.yml`: Python 3.10 and 3.12 test matrix, CLI smoke checks, SARIF validation, and offline evidence verification.
- `.github/workflows/qemu-sentry.yml`: QNX SDP 8.0 installation, QNX C builds, QEMU boots, independent blast verification, ADAS policy-model verification, and `secpolgenerate` capture.

The local review environment used for this package did not have QNX SDP 8.0 or QEMU installed. The live target evidence included here was captured in the QNX-enabled workflow and is stored in `evidence/`; this review reran the complete host suite, both offline replay sets, the host C parser test, the local API route smoke checks, and Chromium interaction checks at desktop and mobile widths. It does not claim a new QNX boot.

## Try it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
secpol-audit check examples/adas_12svc.secpol --ifs examples/adas_12svc.ifs
make verify-offline
pytest -q
```

Start with the [product overview](https://anshika-lamba.github.io/secpol-audit/), then open the [interactive engineering workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html) to switch captures and inspect individual records. For a guided reproduction, follow the [QNX 8.0 codelab](https://anshika-lamba.github.io/secpol-audit/codelab/).

## Limitations and non-claims

- The live target scope is QNX Neutrino 8.0 under QEMU x86_64 TCG. No physical QNX hardware run is included in this evidence package.
- The tool is not a formal verifier and does not prove that every possible policy execution is safe.
- The static graph is only as complete as the parser's supported policy constructs and the supplied IFS/policy inputs.
- `channel_connect` and resource-manager probes have environment-dependent outcomes; missing names, collisions, and setup failures are classified as inconclusive or setup failures rather than policy denials where appropriate.
- The Build Doctor's PASS status means no blocking static diagnostic errors were reported. Its heuristic warnings are still shown, and it does not replace a successful `mkifs` or `secpolcompile` run.
- The target snapshot leaves CPU, memory, uptime, thread, and scheduler fields unavailable where they were not captured.
- The build witness's SHA-256 chain detects later modification relative to the chain but does not authenticate capture origin or time without an external trust anchor. Its human-review gate is currently `NOT_REVIEWED` in the generated example chain.
- The work is a developer tool and demonstration, not a QNX certification, product-security assessment, or safety case.

## Why this is useful

The contribution is the join between policy intent and observed enforcement. A reviewer can see the predicted path, the operation-level result, the kernel event that agrees or fails to agree with it, and the effect of a proposed cut. That makes a policy review more falsifiable than a static warning list and more explainable than a raw trace dump, while keeping the evidence boundary visible at every step.
