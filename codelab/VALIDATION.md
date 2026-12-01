# Codelab validation record

## Validation status

| Check | Status | Evidence / boundary |
|---|---|---|
| Host tests for codelab additions | PENDING PR CI | Must be run on the PR head; this document is not a test result |
| Shell syntax, host C fallback, challenge validator | PENDING PR CI | Host checks do not compile the QNX-only source branch |
| Fresh resource-manager QEMU exercise | NOT RUN for this revision | Requires QNX SDP 8.0 and QEMU; the manual QNX workflow runs the new script |
| Fresh generated-min-cut QEMU exercise | NOT RUN for this revision | Requires QNX SDP 8.0 and QEMU; the script compiles and boots the exact output |
| Existing project QNX QEMU baseline | PASS on prior main commit fcdc5b2137af67c24a2098820c114750684589a5 | Workflow run 46565012248 booted existing sentry, M3-fixed, blast, and ADAS images. It did not package the codelab resource manager or validate this revision's generated policy |

Update pending rows only from actual workflow results. Keep the two codelab
QEMU rows NOT RUN until the manual QNX 8.0 workflow executes both new scripts
and uploads their logs.

## Reproduction entry points

- Host tests: pytest -q
- Challenge contract: python codelab/check_challenge.py
- Resource manager: bash codelab/run_resource_manager.sh
- Generated repair: bash codelab/run_generated_remediation.sh
- Historical replay: python3 harness/verify_offline.py

A historical log replay is not a fresh boot; synthetic fixtures are not live
evidence.
