# Run 56 — latest successful QNX workflow validation

- Workflow: [QNX 8.0 Live QEMU Sentry, run 56](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522)
- Source commit: [e7ed7fb](https://github.com/anshika-lamba/secpol-audit/commit/e7ed7fbf22bb46edfe1d2142741d94d5d50dd759)
- Result: **success**
- Target: QNX Neutrino 8.0 under QEMU x86_64 TCG (not physical hardware).
- Provenance: [GitHub-signed build-provenance attestation](https://github.com/anshika-lamba/secpol-audit/attestations/79704083)

## What passed

- Engine-generated remediation was byte-identity checked against the booted policy; direct access was denied, the first hop allowed, and the second hop denied with `EPERM`, with PID lineage tying the second-hop attempt to the first-hop child.
- The pinned Prudence-Rover policy booted in QNX 8.0 QEMU and passed its runtime audit, including the expected allow and `EPERM` denial cases.
- Codelab resource-manager runtime exercise and independent blast verification passed.
- ADAS policy model completed 16/16 scheduled probes; some relationships remain `STATIC_ONLY`.
- `secpolgenerate` capture/log verification passed.
- Provenance receipt covered 11 images, 10 compiled policies and 9 logs.

## Artifact index and retention

[`ARTIFACT_INDEX.json`](ARTIFACT_INDEX.json) records the seven GitHub Actions artifact IDs, sizes, archive SHA-256 digests and expiry timestamps.

**Important:** this directory is a durable metadata/provenance index, not a copy of the seven ZIP payloads or their extracted raw logs/images. The Actions artifacts expire on **2027-03-11**. Download and preserve the bundles separately before that date if permanent raw evidence is required. Do not describe the payloads as committed until those files have actually been added and verified.

## Scope boundaries

AArch64 was cross-compiled, not boot-tested. This run does not establish physical-hardware behavior, production certification, universal policy safety, or that the host-side statically remediated third-party snapshot was itself compiled or booted.
