# QNX 8.0 policy audit: generated, vendor-documentation, and pinned external policies

**Status:** provenance-attributed audits of one QNX-generated policy, one vendor syntax example, and two pinned third-party policy snapshots  
**Audit scope:** source provenance, parser compatibility, host-side findings, graph analysis, static remediation invariants, and the separately recorded Run 56 Prudence runtime exercise  
**QNX compiler/runtime status:** the vendor documentation fixture passed QNX SDP 8.0 `secpolcompile` in Run 53. The original pinned Prudence snapshot was compiled and booted in Run 56; its host-remediated copy was not compiled or booted. The J24 snapshot was not compiled or booted.

## Executive summary

This audit records four distinct inputs and does not conflate their provenance or validation level:

1. **QNX-generated runtime policy:** output from this project's QNX 8.0 QEMU exercise, not an unrelated customer deployment.
2. **Vendor documentation syntax fixture:** a limited transcription of a QNX SDP 8.0 Utilities Reference example, not a deployed policy.
3. **Prudence Rover policy:** a public hackathon-project snapshot pinned to an immutable upstream commit; not a production deployment.
4. **Ephemeral V2V J24 policy:** a public draft/candidate snapshot pinned to an immutable upstream commit; not certified.

The two third-party snapshots are exercised through parser, graph analysis, checks, and static remediation in CI. The Prudence snapshot has two one-hop escalation paths that the host remediation engine removes while preserving all 13 review edges. Separately, Run 56 compiled and booted the original pinned Prudence snapshot and exercised its declared runtime boundaries; that run does not apply to the remediated output. The J24 snapshot has no escalation paths before or after remediation; the engine leaves it unchanged and preserves all 12 review edges. The J24 analysis and both remediation outputs remain host-side static results.


## Audit A — QNX-generated runtime policy

### Provenance

| Field | Value |
|---|---|
| Source | QNX `secpolgenerate` output captured in the project's QNX 8.0 QEMU exercise |
| Policy file | `evidence/secpolgenerate/qnx8_generated.secpol` |
| Raw capture | `evidence/secpolgenerate/secpolgen_capture.log` |
| Generator error output | `evidence/secpolgenerate/qnx8_errors.txt` |
| Generator unused output | `evidence/secpolgenerate/qnx8_unused.txt` |
| Policy byte length | 1,649 bytes |
| Policy SHA-256 | `f08643016f4cee1e55f794e0dd04d509ae23cd96999aa45888784070927a8769` |
| Git blob object ID (policy) | `d4c966874283b5574f2152732d159e90a07f1488` |
| Capture markers | `SECPOLGEN_CAPTURE_BEGIN/END`, `SECPOLGEN_POLICY_BEGIN/END`, `SECPOLGEN_UNUSED_BEGIN/END`, `SECPOLGEN_ERRORS_BEGIN/END` |
| Deployment provenance | Project QEMU demonstration environment; not a customer or production deployment |
| Independent collection | No; captured by this project's own QNX exercise |

The raw capture includes a `pidin` snapshot showing `can_server` running as `can_hal_t`, plus the policy text emitted between the explicit `SECPOLGEN_POLICY_BEGIN` and `SECPOLGEN_POLICY_END` markers. The repository's main CI workflow runs `secpol-audit check evidence/secpolgenerate/qnx8_generated.secpol` and rejects parser exit code 2.

The policy SHA-256 identifies the committed policy file bytes. The Git blob ID is Git's object identifier and is not a SHA-256 digest.

### Policy relationships observed in the policy text

| Source type | Authorized relationship | Target/resource | Interpretation |
|---|---|---|---|
| `pipe_t` | `settypeid:pipe_t__run` plus `derive_type pipe_t run pipe_t__run` | `pipe_t__run` | Explicit derived-type transition |
| `slogger2_t` | `settypeid:slogger2_t__run` plus `derive_type slogger2_t run slogger2_t__run` | `slogger2_t__run` | Explicit derived-type transition |
| `random_t` | `channel_connect:slogger2_t` | `slogger2_t` channel | Explicit channel-connect ability |
| `can_hal_t` | `allow_attach` | `/dev/name/local/can_ctrl` | Resource-manager attachment path |

These are policy-authorized relationships, not vulnerability findings by themselves. The presence of a `settypeid` rule does not establish that a transition is exploitable or inappropriate; that requires the surrounding process, identity, and policy context.

The generator's committed `errors` and `unused` outputs contain only their explanatory comments. This describes the contents of this capture; it does not prove that every possible system operation was exercised or that the policy is complete.

### Validation boundary

- **Parser:** existing CI checks this exact committed file and fails if the CLI reports a parse error (exit code 2).
- **QNX generation:** the committed raw capture contains the generated policy and surrounding QNX console evidence.
- **QNX compilation of this exact policy:** not separately established by this audit document.
- **Runtime exercise of every policy relationship:** not established. The capture proves generator output and a process snapshot, not that every listed permission was exercised.
- **Independent external deployment:** not established.

This is a genuine QNX-generated policy captured from the project's runtime exercise. It is stronger than a synthetic fixture, but it is not independent validation against an unrelated external product.

## Audit B — official QNX documentation syntax fixture

## Provenance

| Field | Value |
|---|---|
| Publisher | QNX |
| Product/documentation | QNX SDP 8.0 Utilities Reference |
| Page | `secpol` |
| Source URL | https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html |
| Source section | “Filtering examples, based on a specific policy” |
| Retrieval date | 2026-12-06 |
| Source classification | Vendor documentation example |
| Deployment provenance | None stated by the source |
| Original filename | No downloadable policy file is provided by the source page |
| Local fixture | `tests/fixtures/external/qnx8_secpol_utility_example.secpol` |
| Fixture construction | Text transcription of the published example; indentation normalized; statement content retained |
| Fixture size | 842 bytes |
| Fixture SHA-256 | `9a8f3631d85469d15e7265c811cbfaf8282fdff8fb387499cf3d8af3c9b17302` |
| Redistribution/licensing | The QNX page does not provide a separate license for the example. The fixture is retained as a limited test excerpt with attribution; no broader redistribution permission is asserted. |

The SHA-256 identifies the exact local fixture bytes in this repository. It is not a hash published by QNX and must not be described as a hash of an original vendor-delivered file.

### Policy relationships visible in the published example

The example declares `sshd_t`, `user_1_t`, `user_2_t`, and `iosock_t`. Its `sshd_t` ability rule includes:

- `settypeid:user_1_t,user_2_t`
- `gain_priv:channel_connect`

The policy also declares:

```secpol
allow { root_t user_1_t } iosock_t:channel connect;
```

At the policy-text level, this expresses a conditional type-transition relationship from `sshd_t` to either named user type, and an explicit channel-connect permission from `user_1_t` to channels of type `iosock_t`. The QNX reference's own filter output further describes the `SETTYPEID` grant as root-only for this example. Therefore, any interpretation of this path must retain the effective-UID condition; it is not an unconditional transition for every `sshd_t` process.

The example also declares `allow_attach iosock_t /dev/socket/...`, `allow_attach iosock_t /dev/crypto`, and `allow_attach qconn_t / iosock_t`. The QNX documentation explains that the latter can create a channel of type `iosock_t` through an attachment by `qconn_t`.

These are policy semantics documented by QNX. This audit does not claim that the named processes or paths exist in a deployed system, or that the example is a complete or recommended production policy.

### Parser compatibility result

The parser accepts the full QNX-published SDP 8.0 Utilities Reference example.

- Sticky `nonroot`: retained on each subsequent ability in the same `allow` statement.
- Postfix `unlock` and `noinherit`: attached to the preceding ability (`fork unlock noinherit`, `spawn noinherit`).
- Negative `-mem_phys`: represented as a statement-local exclusion, not a universal deny rule or a positive grant.

The host regression test checks the five abilities in the `iosock_t` rule and asserts that all retain `nonroot`, then checks postfix modifiers and negative-exclusion semantics.

**Boundary:** parser behavior is established by host CI, and the exact vendor example separately passed QNX SDP 8.0 `secpolcompile` in Run 53. This does not establish image construction, runtime enforcement, or production suitability.

## Validation record

| Validation | Result | Evidence/boundary |
|---|---|---|
| QNX-generated policy provenance | RECORDED | Committed policy and raw `secpolgenerate` capture in `evidence/secpolgenerate/` |
| QNX-generated policy hash | RECORDED | SHA-256 above over the 1,649-byte committed policy |
| Existing parser check for generated policy | CI-ENFORCED | Main CI checks this exact path and rejects parse exit code 2 |
| Source attribution | PASS | Official QNX SDP 8.0 Utilities Reference page and named section |
| Fixture hash | RECORDED | SHA-256 above, computed over the committed 842-byte fixture |
| Parser behavior | HOST CI PASS — main CI `48700070077` | The fixture parses; all five `iosock_t` abilities retain sticky `nonroot`; `fork` retains postfix `unlock` + `noinherit`; `-mem_phys` remains a statement-local exclusion |
| `secpolcompile` for the documentation fixture | QNX COMPILER PASS — [Run `48699358432`](https://github.com/anshika-lamba/secpol-audit/actions/runs/48699358432) | The exact vendor Utilities Reference fixture compiled successfully with QNX SDP 8.0 `secpolcompile`. This is compiler acceptance, not a boot or runtime-enforcement claim. |
| `mkifs` | NOT RUN | No image build was performed |
| QNX runtime | NOT RUN | No target or QEMU boot of this documentation fixture was performed |
| Pinned external snapshot parser/graph audit | HOST CI PASS | Prudence Rover: 6 types, 10 findings, 2 paths; J24: 8 types, 1 finding, 0 paths |
| Prudence Rover static remediation | HOST CI PASS | Two escalation paths removed; 13/13 review edges preserved; 8 findings remain |
| J24 static remediation | HOST CI PASS | Already had zero paths; unchanged policy; 12/12 review edges preserved |
| Remediated policy output files | CI ARTIFACTS | JSON reports and hash-identified `.remediated.secpol` files emitted by the audit script |
| `secpolcompile` for third-party snapshots | NOT RUN | No compiler acceptance is claimed for either pinned third-party policy |
| QNX runtime for third-party snapshots | NOT RUN | Neither third-party policy has been booted or runtime-enforced here |
| Remediation/min-cut | NOT RUN | No remediation is proposed for a vendor documentation example |

Do not count the documentation example as an independent production policy, a stock-image policy, or a compiler-validated external policy. The QNX-generated policy is from this project's own QEMU exercise, not an unrelated external deployment.

## Reproduction

From a source checkout with the project's test dependencies installed:

```bash
python -m pytest -q tests/test_external_qnx_documentation_policy.py
```

Verify the QNX-generated runtime policy digest:

```bash
sha256sum evidence/secpolgenerate/qnx8_generated.secpol
```

Expected digest:

```text
f08643016f4cee1e55f794e0dd04d509ae23cd96999aa45888784070927a8769  qnx8_generated.secpol
```

Verify the documentation fixture digest:

```bash
sha256sum tests/fixtures/external/qnx8_secpol_utility_example.secpol
```

The expected digest is:

```text
9a8f3631d85469d15e7265c811cbfaf8282fdff8fb387499cf3d8af3c9b17302  qnx8_secpol_utility_example.secpol
```

## Sources

1. Repository evidence: [QNX-generated policy](../evidence/secpolgenerate/qnx8_generated.secpol), [raw generator capture](../evidence/secpolgenerate/secpolgen_capture.log), [generator errors](../evidence/secpolgenerate/qnx8_errors.txt), and [generator unused output](../evidence/secpolgenerate/qnx8_unused.txt).
2. QNX, [`secpol` — QNX SDP 8.0 Utilities Reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html), especially “Filtering examples, based on a specific policy” and the `settype` filter output.
3. QNX, [Security policy language — QNX SDP 8.0 System Security Guide](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html), for policy syntax and ability semantics.
4. QNX, [`secpolcompile` — QNX SDP 8.0 Utilities Reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolcompile.html), for the host-side compilation workflow.

---

**Scope statement:** This audit includes one QNX-generated policy from the project's own QNX runtime exercise, one vendor-published grammar example, and two pinned public third-party policy snapshots. The third-party snapshots provide external source material for host-side analysis, but do not establish validation against a customer or production deployment. Neither third-party snapshot has been independently compiled or booted with QNX here.
