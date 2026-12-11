# Remediation-engine QNX evidence

## Engine-generated remediation: canonical artifacts and latest validation

The engine-generated fixed-policy evidence is preserved in the committed [Run 54 artifact index](../evidence/run_54/ARTIFACT_INDEX.json), captured from source commit [99f64f6](https://github.com/anshika-lamba/secpol-audit/commit/99f64f69874c69d0a936ece4524960cbefcbea3b). The later [Run 56 QNX 8.0 workflow](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522), on merge commit [e7ed7fb](https://github.com/anshika-lamba/secpol-audit/commit/e7ed7fbf22bb46edfe1d2142741d94d5d50dd759), independently reran the engine-generated remediation validation successfully. Run 56 artifacts are downloadable from Actions but are not committed as `evidence/run_56`; Run 54 remains the latest committed canonical evidence index.

The detailed hash-level verification below is retained as a **historical Run 48 record**. Its policy/image/log digests and attestation IDs belong only to Run 48; they are not reused as Run 54 or Run 56 provenance. Run 54's committed subjects and artifact hashes are recorded in its index. Run 56's latest workflow validation is linked above; its downloadable artifacts and attestation belong to that workflow run.

## Historical engine-fix verification: Run 48

Run 48 is a **historical QNX 8.0 capture**, not the latest canonical capture. It was captured on December 4, 2026 from source commit [6f0d982](https://github.com/anshika-lamba/secpol-audit/commit/6f0d98274ae1cf0875ba796adfd7a23d2d2be7f2). The target is QNX Neutrino 8.0 under QEMU x86_64 TCG.

Run 48 built and booted the remediation engine's own M3 output. Its verify_engine_fix.py gate checks three distinct properties:

1. **Policy identity:** the policy embedded in the booted image is byte-identical to a fresh secpol-audit fix result from the declared vulnerable source policy.
2. **Static result:** the generated policy has zero residual escalation paths under the supported static model.
3. **Live behavior and lineage:** the direct connection is denied; hop 1 remains permitted; hop 2 is denied with EPERM; no second-hop operation occurs; and the process attempting hop 2 is the child created at hop 1, checked using the serial PID markers and pidin snapshot.

The QEMU job completed successfully. The original generated policy, compiled policy, IFS image and serial log are retained in the qnx8-images-and-provenance and qnx8-m3-fixed-qemu workflow artifacts. Their digests are indexed in [the Run 48 artifact index](../evidence/run_48/ARTIFACT_INDEX.json).

## Provenance and attestation

The Run 48 schema-v2 PROVENANCE_MANIFEST.json includes these entries:

- evidence_logs_sha256.M3_engine_fixed.log
- generated_policies_sha256.M3_engine_fixed.secpol
- images_sha256.M3_engine_fixed.ifs
- compiled_policies_sha256.M3_engine_fixed.secpol.bin

The QNX workflow created a GitHub build-provenance attestation for this manifest and ran gh attestation verify successfully against it, with the Run 48 source commit supplied as the source digest.

- Manifest subject SHA-256: c8d6abf032ebe7ff1928b32ee06ed0179f9fefad18994098df8a9dc6c76e7e9d
- Attestation: [76295843](https://github.com/anshika-lamba/secpol-audit/attestations/76295843)

The same run also created a separate attestation for the oracle receipt:

- Oracle receipt subject SHA-256: df432999685934a97804c78d6afbfe2986bb42d3a7ab710905f5f7fd218c44b3
- Attestation: [76291765](https://github.com/anshika-lamba/secpol-audit/attestations/76291765)

The workflow log shows the oracle attestation was created and uploaded. The explicit gh attestation verify step in the workflow verified the schema-v2 provenance manifest. Do not conflate those two statuses.

Download the artifact bundles from [Run 48](https://github.com/anshika-lamba/secpol-audit/actions/runs/47307920248). To verify the provenance manifest locally:

~~~bash
gh attestation verify PROVENANCE_MANIFEST.json --repo anshika-lamba/secpol-audit --source-digest 6f0d98274ae1cf0875ba796adfd7a23d2d2be7f2
~~~

The artifacts expire on March 4, 2027. The artifact index records their IDs, archive SHA-256 digests and expiry metadata. The original attested manifest is retained byte-for-byte in the workflow artifact; the repository's Run 48 index is a separate navigation and integrity record, not itself an attested subject.

## Earlier capture

Run 46839434768 produced an earlier engine-fixed capture. It predates the expanded provenance coverage above and is not the canonical latest evidence source. It remains part of the historical workflow record; use Run 48 for the historical engine-fix walkthrough.

## Reproduce the target demonstration

With QNX SDP 8.0, QEMU x86_64 and the configured QNX environment:

~~~bash
source ~/qnx800/qnxsdp-env.sh
make qemu-m3-engine-fixed
~~~

The target build generates the policy using secpol-audit fix, compiles it, packages it into the QNX image, boots the image and runs the content verifier. The QNX-enabled GitHub Actions workflow additionally records artifacts and generates the provenance manifest.

## Scope and limitations

- Target evidence is QNX Neutrino 8.0 under QEMU x86_64 TCG, not physical-hardware validation.
- The engine-fixed scenario is one declared probe schedule, not exhaustive proof of all QNX policy behavior.
- The content verifier checks policy identity, static residual paths, expected output and PID lineage; it is not, by itself, an authenticity mechanism.
- GitHub's build-provenance attestation binds the receipt to workflow/source context. It does not prove that QEMU or the QNX kernel is free of defects.
- A SHA-256 receipt without a valid GitHub attestation is an integrity manifest, not authenticated provenance.
- AArch64 was cross-compiled in Run 48; no AArch64 QEMU runtime boot is claimed.
