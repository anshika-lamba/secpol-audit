# Run 52 — canonical QNX 8.0 evidence

**Capture:** December 9, 2026, 13:31:00 UTC  
**Source commit:** [a15c341](https://github.com/anshika-lamba/secpol-audit/commit/a15c341e74ffb9a783e099a11dcf7144f3642dbf)  
**Workflow:** [QNX 8.0 Live QEMU Sentry · Run 52](https://github.com/anshika-lamba/secpol-audit/actions/runs/48310648225)  
**Target:** QNX Neutrino 8.0 on QEMU x86_64 TCG

This is the latest complete QNX 8.0 capture recorded by the repository. The root [evidence/MANIFEST.json](../MANIFEST.json) points to this directory. Run 48 remains preserved as a previous capture; it is not silently overwritten.

## What Run 52 actually exercised

- **Live compiler/build oracle:** 10 `secpolcompile` cases and 49 `mkifs` cases. The receipt reports 14 conservative parser rejections, zero silent disagreements, zero parser crashes and zero unexpected `mkifs` execution errors. The 14 rejections are cases where the parser declined a construct accepted by the QNX tool; this is conservative coverage, not a parser/compiler equivalence claim.
- **Vulnerable and hardened M3/M0 sentry captures:** the vulnerable lineage log records the two-hop process transition; the hardened capture records the first-hop denial.
- **Remediation-engine output:** the generated `M3_engine_fixed` policy was compiled and booted; the workflow asserted its expected remediation result.
- **Resource-manager codelab:** the persistent resource manager exercised allowed attachment, a separate successful client open and policy-denied attachment.
- **Blast probes:** M0 and M3 each completed their declared 12-probe schedules with zero mismatches and zero dropped events.
- **ADAS policy model:** vulnerable and fixed 12-type model scenarios completed 16 scheduled probes each.
- **Stock policy generation:** the `secpolgenerate` capture image booted and produced its generated policy.
- **Kernel event capture:** real `libsecpolev` logs were collected and inspected by the workflow.

The workflow completed successfully. Its single `qemu-sentry` job created two GitHub build-provenance attestations: one for `qnx8_oracle_receipt.json` and one for `PROVENANCE_MANIFEST.json`. The workflow ran `gh attestation verify` successfully for the provenance manifest. The oracle receipt attestation was created and uploaded; the log does not show a separate verify invocation for that subject.

## Attested subjects

| Subject | SHA-256 | Attestation |
|---|---|---|
| `PROVENANCE_MANIFEST.json` | `044089aa4bdf82485c6f654fb98178d01c5baf1035d842f46f1c770b6edffe05` | [78670244](https://github.com/anshika-lamba/secpol-audit/attestations/78670244) |
| `qnx8_oracle_receipt.json` | `5413df0139faf680a7d5a5c81851c168b2ac555949605be1e18a6664ef9d56df` | [78665457](https://github.com/anshika-lamba/secpol-audit/attestations/78665457) |

The index records all seven artifact IDs, ZIP SHA-256 digests, sizes, creation times and expiry times. It also records the policy, generated-policy, compiled-policy, IFS-image and evidence-log digests from the original provenance manifest. The original files remain in the GitHub Actions artifacts; they were not rewritten after attestation.

## Download and verify

The original files are retained in the seven GitHub Actions artifacts attached to [Run 52](https://github.com/anshika-lamba/secpol-audit/actions/runs/48310648225). With GitHub CLI:

~~~bash
gh run download 48310648225 --repo anshika-lamba/secpol-audit
gh attestation verify PROVENANCE_MANIFEST.json --repo anshika-lamba/secpol-audit --source-digest a15c341e74ffb9a783e099a11dcf7144f3642dbf
gh attestation verify qnx8_oracle_receipt.json --repo anshika-lamba/secpol-audit --source-digest a15c341e74ffb9a783e099a11dcf7144f3642dbf
~~~

The second command above is the documented verification procedure for the oracle receipt; unlike the manifest, the workflow log does not record that it was executed during Run 52.

## Trust boundaries and limitations

- The source commit is `a15c341...`, before PRs #142–#146. Run 52 does **not** attest to the later external-policy report generation or the path-analysis fixes merged afterward. The runtime capture remains useful evidence for the QNX probe/sentry/harness behaviour at its source revision, not proof of the current analyzer's later static semantics.
- The target was QNX Neutrino 8.0 under QEMU x86_64 TCG, not physical QNX hardware.
- AArch64 was cross-compiled only; this run did not boot an AArch64 image.
- The ADAS fixture is a 12-type policy model, not twelve independent production services.
- `COMPLETE` means a capture satisfied its declared probe schedule and correlation contract. It does not mean the vulnerable policy is secure.
- GitHub build-provenance attestations bind receipt files to workflow/source context. They do not prove QEMU or the QNX kernel is defect-free.
- GitHub Actions artifacts expire **March 9, 2027 at 13:17:31 UTC**. Regenerate them by rerunning the QNX workflow after expiry; the index does not present temporary artifact links as permanent archival storage.

Run 48 remains available at [its historical evidence index](../run_48/README.md).
