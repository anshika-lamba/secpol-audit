# Run #46 evidence preservation

This branch imports the exact QNX 8.0 Live QEMU Sentry artifacts from successful workflow run 47253832034.

The importer is intentionally pinned to source commit 1a6c97f274dcd000d3c98d574e697d732c2228db and the seven artifact names from that run. It verifies the schema-v2 provenance manifest, the distinct schema-v1 oracle receipt, every manifest-declared evidence-log hash, every compiled-policy/generated-policy/IFS hash, and the source-policy hashes at the captured commit before writing evidence/run_46/.

Large compiled policies and IFS images remain in the original Actions artifacts; their hashes and names are preserved in BINARY_ARTIFACT_INDEX.md. The committed evidence package contains the receipt, manifest, raw text logs, completeness JSON, and checksums.

The import workflow is triggered by the initial push of its own workflow file. It writes the verified package back to this branch.