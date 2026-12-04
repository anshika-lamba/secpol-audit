# Run 46 binary evidence retained as Actions artifacts

Compiled policies and IFS images were hash-verified during import and intentionally remain in the original Actions artifacts as generated binaries.

Workflow: https://github.com/anshika-lamba/secpol-audit/actions/runs/47253832034

- ADAS_12svc_blast.ifs: SHA-256 9a57b3a7985868ae71d4f239a1ee88f913fb2bd7248901fbced2595b8653d721
- ADAS_12svc_blast.secpol.bin: SHA-256 2a6459ad40e77230542b08e6446a839432859ea39dd23b285e834a2f19f85a67
- ADAS_12svc_fixed_blast.ifs: SHA-256 966ea5978e49b20bed916d78a5080745950e1fa7f7baa7661193a81670e28f1f
- ADAS_12svc_fixed_blast.secpol.bin: SHA-256 b644c6d5507061141c0da00234146853cb86d3c2a0f701458ad88ce8437a0e81
- M0_blast_clean.ifs: SHA-256 1a967cf78d5fbae488cc89d1d44774d1aef3f833fc1985fab2169e8ac9fb3530
- M0_blast_clean.secpol.bin: SHA-256 3e4081f973c3e41ed6001467fde075a82593d2ddaa3fdf3367fc82b35f07d964
- M0_sentry_clean.ifs: SHA-256 73fc2260e9baca18ac4bc162123765f84d26e4e9c1ee538a45c4b93e2a8c4e4c
- M0_sentry_clean.secpol.bin: SHA-256 29a3471639122973b7ea33c4262f8de7648fa3dd3b929b5dde419e471d068c16
- M3_blast_escalate.ifs: SHA-256 2690786772119782c8d43095847f2b82ad61cdd733feb1487ab99b0cfbb53631
- M3_blast_escalate.secpol.bin: SHA-256 4ad8b3a65fac586d65266ef7cb04e103b8b8b242e684455a86246053ae592ab8
- M3_engine_fixed.ifs: SHA-256 d31b776000ecfc41da8e0d6c7f951f45d915e16ca5263da9e04da31f76a23f41
- M3_engine_fixed.secpol.bin: SHA-256 ce9746ef5fdb94b3dc1c5a3b40a44a2f927bcbe3158b5702b5754490faa14ce7
- M3_fixed.ifs: SHA-256 e52ff5dac2a0f59262b0d2312db037e559021707abe177488c8df9bdcf8862a1
- M3_fixed.secpol.bin: SHA-256 ce28c8b89b4635944dac89d656e6f98658d3bd8efee2790bb09bca2e21f3c784
- M3_sentry_escalate.ifs: SHA-256 90ece3c5bc35781286dc904a66a83bb394cdc22f6f2732320428bc8a00219d90
- M3_sentry_escalate.secpol.bin: SHA-256 1e71cb2251631b6f169fd26db12a211e70e81726969a465c7ef61c0ff50bc107
- secpolgen_capture.ifs: SHA-256 a9d6a23e6d09f65a4e28fd25109087c0e19433cbaca1af94d85b046b8f7fe03d

The schema-v2 manifest contains the complete hash inventory. This commit preserves the receipt, manifest, raw logs, and machine-readable completeness reports.
