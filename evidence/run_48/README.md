# Run 48 — canonical QNX 8.0 evidence

**Capture:** December 4, 2026, 09:49:56 UTC  
**Source commit:** [6f0d982](https://github.com/anshika-lamba/secpol-audit/commit/6f0d98274ae1cf0875ba796adfd7a23d2d2be7f2)  
**Workflow:** [QNX 8.0 Live QEMU Sentry · Run 48](https://github.com/anshika-lamba/secpol-audit/actions/runs/47307920248)  
**Target:** QNX Neutrino 8.0 on QEMU x86_64 TCG

This directory is the canonical index for the latest complete QNX 8.0 capture bundle currently recorded by the repository. The root [evidence/MANIFEST.json](../MANIFEST.json) points here. The November 29 manifest has been retained under [evidence/archive/](../archive/MANIFEST_2026-11-29.json) as historical evidence; it is no longer the current capture record.

## What is in the record

[ARTIFACT_INDEX.json](ARTIFACT_INDEX.json) records all seven GitHub Actions artifacts, artifact IDs, archive SHA-256 digests, capture metadata, per-subject hashes and retention dates. The original schema-v2 PROVENANCE_MANIFEST.json, QNX images, compiled policies, logs and oracle receipt remain in the immutable workflow artifacts so their bytes match the attested subjects.

Run 48 produced:

- **Live oracle:** 10 secpolcompile cases and 49 mkifs cases; 14 conservative rejections; zero silent disagreements, parser crashes or mkifs execution errors.
- **Remediation engine:** booted the generated M3_engine_fixed policy; the verifier checked that the booted policy matched the engine output byte-for-byte, had zero residual static escalation paths, and denied the second hop with EPERM from the first-hop child process.
- **Resource manager:** ran the persistent codelab resource manager and checked allowed attachment, a separate successful client open, and policy-denied attachment.
- **Blast probes:** completed the independent M0/M3 probe schedules and their correlation checks.
- **ADAS policy model:** ran vulnerable and fixed 12-type model scenarios with 16 scheduled probes each.
- **Sentry lineage:** captured the M0 clean and M3 two-hop lineage logs.
- **secpolgenerate:** booted the capture image and extracted its generated policy.

The workflow job completed successfully. It created GitHub build-provenance attestations for both the oracle receipt and the schema-v2 provenance manifest, then ran gh attestation verify on the provenance manifest.

## Download the original attested files

The source files are retained in seven GitHub Actions artifacts attached to [Run 48](https://github.com/anshika-lamba/secpol-audit/actions/runs/47307920248). With GitHub CLI installed:

~~~bash
gh run download 47307920248 --repo anshika-lamba/secpol-audit
~~~

To verify the two attested subjects, download the corresponding artifacts and run:

~~~bash
gh attestation verify PROVENANCE_MANIFEST.json --repo anshika-lamba/secpol-audit --source-digest 6f0d98274ae1cf0875ba796adfd7a23d2d2be7f2
gh attestation verify qnx8_oracle_receipt.json --repo anshika-lamba/secpol-audit --source-digest 6f0d98274ae1cf0875ba796adfd7a23d2d2be7f2
~~~

The attestation subjects are:

| Subject | SHA-256 | Attestation |
|---|---|---|
| PROVENANCE_MANIFEST.json | c8d6abf032ebe7ff1928b32ee06ed0179f9fefad18994098df8a9dc6c76e7e9d | [76295843](https://github.com/anshika-lamba/secpol-audit/attestations/76295843) |
| qnx8_oracle_receipt.json | df432999685934a97804c78d6afbfe2986bb42d3a7ab710905f5f7fd218c44b3 | [76291765](https://github.com/anshika-lamba/secpol-audit/attestations/76291765) |

The artifact ZIP SHA-256 digests are in ARTIFACT_INDEX.json. The manifest inside the images/provenance artifact separately records hashes for 10 source policies, 2 generated policies, 9 compiled policies, 10 IFS images and 8 primary evidence logs. The sentry artifact additionally contains two raw sentry logs whose hashes are recorded in the index.

## Trust boundaries and limitations

- The source commit for this capture is 6f0d982..., not the current main HEAD. Later documentation commits do not change the source identity of this capture.
- The workflow target is QEMU x86_64 TCG, not physical QNX hardware.
- AArch64 was cross-compiled only; Run 48 did not boot an AArch64 QEMU image.
- The ADAS sample is a 12-type policy model, not twelve independent production services.
- COMPLETE means a capture met its declared probe schedule and correlation contract. It does not mean the vulnerable policy is secure.
- GitHub Actions artifacts are temporary and expire on March 4, 2027. Regenerate them by running the QNX workflow after expiry; the index does not pretend that temporary artifact URLs are permanent archival storage.
- A GitHub build-provenance attestation binds the receipt to workflow/source context. It does not prove QEMU or the QNX kernel is free of defects.

The root manifest verifier checks that this index, its attested-subject digests, the artifact inventory and the archived November 29 manifest remain internally consistent. It does not download external artifacts during ordinary CI.
