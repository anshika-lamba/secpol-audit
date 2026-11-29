# Judge demo runbook (3 minutes)

This is the live-demo script for the QNX Global Hackathon submission. It is deliberately centered on one falsifiable result: a policy that blocks direct access can still permit a transitive two-hop privilege path, and a hardened policy can block the first transition without breaking the legitimate control operation.

## Before the demo

1. Open the public [product overview](https://anshika-lamba.github.io/secpol-audit/).
2. Have the [engineering workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html) open in a second tab.
3. In the workbench, select **M3 · Vulnerable** first. Confirm the two-hop path and capture counters are visible.
4. Know where the raw first-hop and second-hop receipts expand. Do not spend the demo searching through menus.
5. Keep the [QEMU evidence workflow](https://github.com/anshika-lamba/secpol-audit/actions/workflows/qemu-sentry.yml) and [signed provenance attestation](https://github.com/anshika-lamba/secpol-audit/attestations/73687208) available as backup verification links.

If the live site or network fails, use the committed evidence in the repository and the successful QEMU workflow run. Say explicitly that this is an offline replay of previously captured QEMU evidence, not a fresh target boot.

## Three-minute script

| Time | Show | Say |
| --- | --- | --- |
| 0:00–0:25 | Product overview, then workbench | “QNX security policy is spread across type transitions, abilities, boot wiring, and attachment permissions. A rule-by-rule review can miss a privilege path created by composing individually plausible rules. This tool connects the static policy path to target-side operation results and independent kernel events.” |
| 0:25–1:05 | Workbench → **M3 · Vulnerable** → path view | “Here is the modeled path: `ivi_ui_t → diag_helper_t → can_hal_t`. Direct access from the UI domain to `can_ctrl` is denied. But that does not settle the question: the UI can transition to a helper, and the helper can transition again. The second process reaches the hardware-facing resource.” |
| 1:05–1:40 | Expand both hop receipts | “These are not just graph edges. The target probe records the syscall result; the QNX `libsecpolev` observer records the corresponding security event. The verifier correlates the records by PID, and the lineage records connect parent and child processes. The M3 capture completed its declared 12-probe schedule: 12 correlated events, zero drops, zero mismatches.” |
| 1:40–2:10 | Switch to **M0 · Remediated** | “Now compare the hardened capture. The first transition is denied with `EPERM`, so the second hop is not reached. The capture is still complete. Completeness means the evidence matches the declared schedule; it does not mean the policy is vulnerable or secure.” |
| 2:10–2:35 | Show legitimate planner control result and remediation preview | “We also retain a positive control: the legitimate planner operation still succeeds. The remediation is a reviewable diff, not an automatic policy rewrite. That matters because a fix that blocks the attack by breaking valid IPC is not a useful fix.” |
| 2:35–3:00 | Show evidence limits / provenance | “These target results are QNX Neutrino 8.0 under QEMU x86_64 TCG, not physical-hardware measurements. Static reachability, syscall outcomes, and PID-correlated kernel events are labelled separately. The build manifest has a GitHub-signed provenance attestation; that attests the workflow provenance of the manifest, not the correctness of QEMU or a physical device.” |

## Non-negotiable accuracy notes

- **Do not say the UI directly opened `can_ctrl` in M3.** Its direct `name_open` is denied. The demonstrated access is through the two successful `settypeid` transitions; the second-hop process reaches `can_ctrl`.
- **Do not equate static analysis with runtime proof.** A static path is a prediction from policy. Runtime proof in this demo means a probe result correlated with a QNX security event by PID.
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
- [Fresh QEMU run #34](https://github.com/anshika-lamba/secpol-audit/actions/runs/46261359036)
- [Signed manifest attestation](https://github.com/anshika-lamba/secpol-audit/attestations/73687208)
- [Submission narrative](SUBMISSION.md)
- [Product overview](https://anshika-lamba.github.io/secpol-audit/)
- [Engineering workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html)
