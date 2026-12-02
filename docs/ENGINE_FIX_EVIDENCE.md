# Remediation-engine QNX evidence

## What the current committed capture establishes

The committed `M3_engine_fixed` capture was produced by QNX SDP 8.0 under QEMU x86_64 TCG (GitHub Actions run [46839434768](https://github.com/anshika-lamba/secpol-audit/actions/runs/46839434768)). Its serial records show:

- direct connection denied with `EPERM`;
- hop 1 spawned successfully (child PID `16388`);
- `DIAG_HELPER_START` ran as PID `16388`;
- hop 2 was denied with `EPERM`; and
- the completion marker was emitted.

The booted policy is the remediation engine's generated output. The content verifier checks the engine output, static residual paths, the expected serial-record cardinality, the denial outcomes, the process PID relationship, and the server type in the `pidin` snapshot.

This is meaningful target evidence, but two distinct claims must not be conflated:

1. **Content validation:** a log and policy satisfy the expected record and policy checks.
2. **Origin provenance:** a trusted CI workflow produced those exact bytes.

A text marker such as `SYNTHETIC UNIT-TEST FIXTURE` is only a fixture label. Removing it from a copied fixture cannot cryptographically establish that the remaining bytes came from QEMU. The parser/verifier is not, by itself, an authenticity mechanism.

## Signed provenance receipt

The QNX workflow now includes the engine-fixed serial log and generated plaintext policy in `PROVENANCE_MANIFEST.json`:

- `evidence_logs_sha256.M3_engine_fixed.log`
- `generated_policies_sha256.M3_engine_fixed.secpol`
- `images_sha256.M3_engine_fixed.ifs`
- `compiled_policies_sha256.M3_engine_fixed.secpol.bin`

The workflow then creates a GitHub build-provenance attestation for that manifest and verifies the attestation with the GitHub CLI before uploading the receipt. The attestation binds the manifest digest to the workflow identity; the manifest binds the listed artifact digests to the engine-fixed log, generated policy, IFS image, and compiled policy.

After a fresh successful workflow run, download the `PROVENANCE_MANIFEST.json` from the `qnx8-images-and-provenance-<commit>` artifact and verify it:

```bash
gh attestation verify PROVENANCE_MANIFEST.json \
  --repo anshika-lamba/secpol-audit
```

Then compare the hashes in the receipt with the committed or downloaded evidence files. The attestation is only as current as the workflow run that produced it; the older run `46839434768` predates this expanded manifest coverage and does not retroactively attest the engine-fixed log.

## Reproduce the target demonstration

With QNX SDP 8.0, QEMU x86_64, and the configured QNX environment:

```bash
source ~/qnx800/qnxsdp-env.sh
make -C qnx_demo qemu-m3-engine-fixed
```

The target build generates the policy using `secpol-audit fix`, compiles it, boots it, and runs the content verifier. The full `.github/workflows/qemu-sentry.yml` workflow additionally generates and signs the provenance receipt.

## Scope and limitations

- Target evidence is QNX Neutrino 8.0 under QEMU x86_64 TCG, not physical-hardware validation.
- The engine-fixed scenario is one declared probe schedule, not exhaustive proof of all QNX policy behavior.
- The content verifier checks expected output and lineage but does not independently prove log origin.
- GitHub's signed build-provenance attestation authenticates the workflow-produced receipt and its declared source context; it does not prove that QEMU or the QNX kernel is free of defects.
- A SHA-256 receipt without a valid GitHub attestation is an integrity manifest, not an authenticated provenance claim.
