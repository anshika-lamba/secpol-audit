# QNX 8.0 live evidence — Run 46

> **Historical archive:** Run 46 has been superseded by the canonical Run 48 evidence. See [Run 48](../run_48/README.md) for the current evidence record.

- Workflow run: https://github.com/anshika-lamba/secpol-audit/actions/runs/47253832034
- Captured source commit: 1a6c97f274dcd000d3c98d574e697d732c2228db
- Capture: QNX SDP 8.0 baseline, x86_64, QEMU TCG
- Provenance manifest: schema v2
- Oracle receipt: schema v1 (distinct schema from the manifest)
- Oracle result: PASS — 49 mkifs cases, 10 secpolcompile cases, 14 conservative rejections, zero silent disagreements, zero parser crashes, zero mkifs execution errors.

## Contents
- qnx8_oracle_receipt.json: differential-oracle cases and tool identities.
- PROVENANCE_MANIFEST.json: schema-v2 capture identity and SHA-256 inventory.
- M3_engine_fixed.log, M3_fixed.log, blast/, adas_blast/, secpolgen/: raw logs and completeness receipts. Every log named by evidence_logs_sha256 was checked before import.
- qemu_logs/: additional sentry serial logs from the same run.
- BINARY_ARTIFACT_INDEX.md: hashes of compiled policies and IFS images retained in the original workflow artifacts.

## Trust boundary
The schema-v2 manifest and oracle receipt are integrity records, not signatures. The receipt explicitly states it is unsigned and does not authenticate capture origin or time. SHA-256 hashes alone are not cryptographic attestation.

AArch64 evidence is not represented here: Run 46 live QEMU oracle is x86_64. AArch64 validation is a separate cross-compilation smoke check, not runtime parity.
