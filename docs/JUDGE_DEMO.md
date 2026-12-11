# Judge demo runbook (3 minutes)

This is the live-demo script for the QNX Global Hackathon submission. It is deliberately centered on one falsifiable result: a policy that blocks direct access can still permit a transitive two-hop privilege path, and a hardened policy can block the first transition without breaking the legitimate control operation.

## Before the demo

1. Open the public [product overview](https://anshika-lamba.github.io/secpol-audit/).
2. Have the [engineering workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html) open in a second tab.
3. In the workbench, select **M3 · Vulnerable** first. Describe the graph as a policy path and the R-010/R-011 records as independent per-edge probes.
4. Keep [`M3_sentry_escalate.log`](https://github.com/anshika-lamba/secpol-audit/blob/main/evidence/qemu_logs/M3_sentry_escalate.log) open in a second tab for the actual parent/child lineage proof, and [`M0_sentry_clean.log`](https://github.com/anshika-lamba/secpol-audit/blob/main/evidence/qemu_logs/M0_sentry_clean.log) for the blocked first-hop proof.
5. Keep the [latest successful QNX validation, Run 56](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522) and its [build-provenance attestation](https://github.com/anshika-lamba/secpol-audit/attestations/79704083) available as backup verification links. Use the [Run 54 committed artifact index](https://github.com/anshika-lamba/secpol-audit/blob/main/evidence/run_54/ARTIFACT_INDEX.json) when a permanent repository artifact is needed; Run 56's downloadable Actions artifacts are temporary and are not committed as `evidence/run_56`.

If the live site or network fails, use the committed evidence in the repository and the successful QEMU workflow run. Say explicitly that this is an offline replay of previously captured QEMU evidence, not a fresh target boot.

## Three-minute script

| Time | Show | Say |
| --- | --- | --- |
| 0:00–0:25 | Product overview, then workbench | “QNX security policy is spread across type transitions, abilities, boot wiring, and attachment permissions. A rule-by-rule review can miss a privilege path created by composing individually plausible rules. This tool connects the static policy path to target-side operation results and independent kernel events.” |
| 0:25–1:05 | Workbench → **M3 · Vulnerable** → path and R-010/R-011 | “Here is the policy path: `ivi_ui_t → diag_helper_t → can_hal_t`. The two visible receipts are independent per-edge probes from different PIDs. They show each transition is permitted when tested separately; they do not by themselves prove one process traversed both edges.” |
| 1:05–1:40 | Open `M3_sentry_escalate.log` | “This separate QEMU sentry capture supplies the process lineage: hop 1 records parent PID 16388 and child PID 20485; hop 2 records parent 20485 and child 20486; the log then records `HOP2_RESULT=GRANTED`. Keep these lineage records distinct from the Blast edge-probe receipts. The 12/12 counters belong to the Blast probe schedule.” |
| 1:40–2:10 | Switch to **M0 · Remediated** and open `M0_sentry_clean.log` | “The M0 sentry capture records the first transition denied with `EPERM` and `child_pid=-1`, so the second-hop process is not spawned. The Blast view is a separate probe schedule; `COMPLETE` refers only to its declared checks.” |
| 2:10–2:35 | Show `SENTRY_CLIENT1_AUTH=OK` and remediation preview | “We retain an allowed audit-reader sentry control request (`SENTRY_CLIENT1_AUTH=OK`) alongside the denied unauthorized request. The remediation is a reviewable diff, not an automatic policy rewrite. That matters because a fix that blocks the attack by breaking valid IPC is not a useful fix.” |
| 2:35–3:00 | Show evidence limits / provenance | “These target results are QNX Neutrino 8.0 under QEMU x86_64 TCG, not physical-hardware measurements. Static reachability, syscall outcomes, and PID-correlated kernel events are labelled separately. The build manifest has a GitHub-signed provenance attestation; that attests the workflow provenance of the manifest, not the correctness of QEMU or a physical device.” |

## Non-negotiable accuracy notes

- **Do not say the UI directly opened `can_ctrl` in M3.** Its direct `name_open` is denied. The demonstrated access is through the two successful `settypeid` transitions; the second-hop process reaches `can_ctrl`.
- **Do not equate static analysis with runtime proof.** A static path is a prediction from policy. Runtime proof in this demo means a probe result correlated with a QNX security event by PID.
- **Do not present R-010 and R-011 as one PID lineage.** They are independent per-edge probes. Use `M3_sentry_escalate.log` for the actual parent/child chain, and `M0_sentry_clean.log` for the blocked first-hop result.
- **Do not say “12 services” for ADAS.** It is a 12-type policy model with 16 scheduled probes.
- **Do not call QEMU results hardware validation, production certification, or formal verification.**
- **Do not imply the remediation preview was itself booted.** M0 is a separate hardened QEMU capture.
- **Do not imply the GitHub attestation independently certifies QNX behavior.** It authenticates the provenance of the manifest subject through the GitHub workflow attestation.

## If a judge asks “what is the actual contribution?”

“The contribution is the auditable join across three layers: a source-attributed transitive policy path, an independent target-side syscall probe, and a PID-correlated QNX kernel security event. The vulnerable and hardened captures use the same declared evidence contract, so the reviewer can inspect why the conclusion changes rather than trusting a single score.”

## If a judge asks “what is not covered?”

“This is a focused QNX 8.0 policy-and-evidence workflow, not a complete formal model of every security-policy construct. The demonstrated live target is QEMU x86_64 TCG. Static parser coverage, runtime probe coverage, and capture completeness are scoped to the supported inputs and declared schedules. Physical hardware and production certification are outside the evidence presented.”

## Five-minute extended walkthrough

If given more time, use this order:

1. **Static path:** show the M3 source-attributed path and explain why the direct-access denial does not rule out transitive access.
2. **Raw evidence:** expand one receipt from each hop; identify probe PID, kernel event PID, operation, verdict, and witness.
3. **Fail-closed correlation:** explain that ambiguous repeated same-PID probes remain unobservable rather than being guessed into a match.
4. **Hardened capture:** switch to M0; show first-hop denial and that the second hop was not reached.
5. **Positive control:** show the legitimate planner operation remains allowed.
6. **Remediation preview:** inspect the unified diff; emphasize no automatic write.
7. **Developer surfaces:** only if asked, show VS Code diagnostics and the read-only MCP server, both backed by the shared analysis service.

## Backup evidence

- [Repository and source](https://github.com/anshika-lamba/secpol-audit)
- [QEMU sentry workflow](https://github.com/anshika-lamba/secpol-audit/actions/workflows/qemu-sentry.yml)
- [Latest successful QNX 8.0 QEMU validation: Run 56](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522) — completed on December 11, 2026. The workflow logs establish the engine-generated remediation validation, pinned Prudence-Rover runtime audit, codelab resource-manager exercise, independent Blast verification, ADAS policy-model schedule (16/16 probes; some relationships remain STATIC_ONLY), stock `secpolgenerate` capture, `libsecpolev` verification, and provenance receipt/attestation checks. Runtime scope is QEMU x86_64 TCG, not physical hardware. Downloadable artifacts belong to the Actions run and are not committed in the repository.
- [Run 56 build-provenance attestation](https://github.com/anshika-lamba/secpol-audit/attestations/79704083)
- [Latest committed canonical evidence index: Run 54](../evidence/run_54/ARTIFACT_INDEX.json). Run 54 is the permanent repository evidence package; do not describe Run 56 Actions downloads as committed artifacts.
- [Submission narrative](SUBMISSION.md)
- [Product overview](https://anshika-lamba.github.io/secpol-audit/)
- [Engineering workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html)
