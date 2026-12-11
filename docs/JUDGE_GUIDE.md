# Judge guide

This is a two-minute evidence map for the QNX Global Hackathon's four equally weighted judging criteria. It points to implementation, user-facing surfaces, the latest successful QNX 8.0 validation (Run 56), and the latest committed canonical artifact index (Run 54). It does not treat static predictions, historical replay, or QEMU evidence as physical-hardware validation.

## Official judging criteria

| Criterion | What to inspect | Source / line | Run and evidence |
|---|---|---|---|
| **Technological Implementation** | QNX policy parsing, type-transition graph, remediation engine, native probes, kernel-event correlation, and fail-closed validation of the engine's exact generated policy. | [Parser](../secpol_audit/parser_secpol.py#L1092), [path analysis](../secpol_audit/paths.py#L221), [remediation](../secpol_audit/remediate.py#L776), [QNX probe](../qnx_demo/kprobe.c#L331), [sentry](../qnx_demo/secpol_sentry.c#L591), [engine-fix verifier](../secpol_audit/verify_engine_fix.py#L53). | [QNX Run 56 validation](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522), [committed Run 54 artifact index](../evidence/run_54/ARTIFACT_INDEX.json). The hash values below are from the committed Run 54 capture. Engine-generated fixed policy SHA-256: `7ddc937a6e4f36146306f5a993699cf31b2a08e4c7680401c282ec1d0b2240a7`; compiled policy SHA-256: `ce9746ef5fdb94b3dc1c5a3b40a44a2f927bcbe3158b5702b5754490faa14ce7`. |
| **Design** | A reviewer can move from blast-radius overview to individual findings, receipts, remediation preview, and raw evidence without treating a summary badge as proof. | [Reviewer map](./REVIEWER_MAP.md), [Workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html), [Blast-Radius Explorer](https://anshika-lamba.github.io/secpol-audit/blast-explorer.html), [dashboard generator](../harness/generate_dashboard.py). | [Main CI](https://github.com/anshika-lamba/secpol-audit/actions/runs/48730481191): browser smoke, package-install checks on Linux/macOS/Windows, and VS Code build all passed. |
| **Potential Impact** | The concrete use case is pre-deployment review of QNX security policies and IFS wiring: identify a transitive privilege path, inspect the evidence level, and review a proposed policy change before target deployment. | [Problem and workflow](./SUBMISSION.md#the-problem), [measured capture scope](./SUBMISSION.md#measured-capture-results), [trust boundaries](./REVIEWER_MAP.md#trust-boundaries). | Run 56 is the latest successful QNX 8.0 QEMU x86_64 TCG validation; Run 54 remains the latest committed canonical artifact index. No customer deployment, physical vehicle, or production compromise is claimed. |
| **Innovation & AI Creativity** | The distinctive engineering idea is to keep static reachability, syscall outcome, and PID-correlated QNX security-event evidence separate, then verify the remediation engine's own generated policy on a booted target. | [Evidence model](./SUBMISSION.md#what-is-different-about-the-evidence-model), [engine-fix verifier](../secpol_audit/verify_engine_fix.py#L1), [QNX event capture](../qnx_demo/secpol_sentry.c#L591). | Run 56's workflow logs revalidate the engine-fix path; the committed Run 54 artifact index records the generated and compiled policy hashes. |

## Prize/category mapping

| Entry | Project evidence |
|---|---|
| Main category: **Developer Tooling & Host Tools** | Host-side parser, analysis, remediation, CLI, reports, Workbench, and Explorer. |
| Bonus: **Best Use of QNX-specific Technologies** | QNX 8.0 `qcc`, `secpolcompile`, `mkifs`, QEMU boot, resource-manager exercise, and `libsecpolev` event capture. |
| Bonus: **Best Codelab / Tutorial** | [Published codelab](https://anshika-lamba.github.io/secpol-audit/codelab/) and [source](../codelab/secpol-audit-qnx8.md#L1). |

## What the QNX evidence establishes

Run 54 is the latest committed canonical artifact index; Run 56 is the latest successful QNX 8.0 QEMU x86_64 TCG workflow validation. Across those captures, the engine-generated fixed policy passed its dedicated verifier: direct access was denied, the first transition was allowed, and the second transition was denied with `EPERM` from the first-hop child process. The Run 54 committed evidence records the live QNX oracle results: 10 `secpolcompile` cases and 49 `mkifs` cases, with 14 conservative rejections and zero silent disagreements, parser crashes, or `mkifs` execution errors.

Run 54 does **not** prove physical-hardware behaviour, AArch64 boot behaviour, production vehicle control, or the runtime behaviour of the pinned third-party Prudence Rover and J24 policies. Those third-party policies have host-side static audits only. The ADAS fixture is a 12-type policy model, not twelve independent production services.

## Evidence vocabulary

- `STATIC_ONLY`: predicted from supported policy/build inputs.
- `SYSCALL_ONLY_UNOBSERVABLE`: a target probe returned, but no matching kernel-event witness was correlated.
- `OBSERVED_AND_CORRELATED`: a target probe and QNX security event were matched under the verifier's PID/completeness rules.

A complete capture is complete only against its declared schedule. It is not a claim that the policy is secure.

## Suggested Devpost gallery captions

1. **The path:** Workbench showing the vulnerable `ivi_ui_t → diag_helper_t → can_hal_t` model.
2. **The target proof:** Run 54 committed engine-fix serial evidence (revalidated in Run 56) showing direct denial, permitted first hop, and second-hop `EPERM`.
3. **The evidence chain:** Run 54 artifact index with generated-policy and compiled-policy SHA-256 values.
4. **The kernel view:** Sentry event stream and PID lineage. Label the committed lineage log by its own capture; do not imply it is the engine-fix log.
5. **The remediation:** Weighted minimum-cut preview and unified diff, clearly marked as a preview.
6. **The reproducibility:** Green QNX Run 56 workflow and successful attestation verification.

## AI-use disclosure

AI coding assistants were used as implementation and review aids during development, including drafting or revising code, tests, and documentation. The project author directed the work, integrated changes, reviewed the resulting diffs, and relied on repository tests and QNX-enabled workflow evidence—not AI-generated assertions—as the basis for the published technical claims.
