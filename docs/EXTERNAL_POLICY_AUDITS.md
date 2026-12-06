# External QNX 8.0 policy example audit

**Status:** documentation-fixture audit; not a production-policy audit  
**Audit scope:** source provenance, supported-syntax review, and fail-closed parser behavior  
**QNX compiler/runtime status:** not executed in this audit

## Executive summary

This audit uses the policy example published in the QNX SDP 8.0 Utilities Reference page for `secpol`, under “Filtering examples, based on a specific policy.” QNX describes it as the example policy used to explain the utility's filters. It is an attributable, vendor-published documentation example—not a policy collected from a deployed QNX system, a customer product, or a stock QNX image.

The fixture exercises several real QNX 8.0 policy constructs: attributes, custom abilities, type declarations, ability grants, `settypeid`, `gain_priv`, `noinherit`, `unlock`, path attachments, and channel-connect rules. It also contains a documented negative ability token, `-mem_phys`, in the `root_t` rule.

The current `secpol-audit` parser rejects that token with a fail-closed parse diagnostic rather than silently ignoring it. This is a concrete compatibility limitation found by comparing the parser with an official QNX 8.0 example. It is not evidence that the policy is exploitable, nor evidence of a QNX compiler disagreement: no QNX compiler was run here.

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

## Analysis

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

The fixture reaches the `root_t` ability block and contains the QNX example's negative ability token:

```secpol
allow root_t self : ability {
      default_priv
      -mem_phys
};
```

The current parser's ability-token validation accepts ability names beginning with an identifier character, but `-mem_phys` begins with a minus sign. The parser therefore raises a `PARSE_ERROR` with the message `Invalid ability name '-mem_phys'`.

This is a fail-closed rejection, not silent acceptance. It also means the current parser cannot ingest this entire official example as-is. The focused regression test records this known limitation so a future parser change cannot accidentally turn it into silent partial acceptance.

**Finding:** documented QNX 8.0 negative ability syntax is not currently supported by the parser.

**Severity:** compatibility gap; not a vulnerability finding.

**Recommended follow-up:** implement the negative-ability grammar only after its exact QNX 8.0 semantics and IR representation are verified against the QNX compiler. Until then, retain fail-closed behavior and disclose the unsupported syntax.

## Validation record

| Validation | Result | Evidence/boundary |
|---|---|---|
| Source attribution | PASS | Official QNX SDP 8.0 Utilities Reference page and named section |
| Fixture hash | RECORDED | SHA-256 above, computed over the committed 842-byte fixture |
| Parser behavior | Regression test added | Test expects a fail-closed diagnostic at `-mem_phys`; CI result is pending PR checks |
| `secpolcompile` | NOT RUN | No QNX SDP 8.0 compiler invocation or output is included in this audit |
| `mkifs` | NOT RUN | No image build was performed |
| QNX runtime | NOT RUN | No target or QEMU boot of this documentation fixture was performed |
| Remediation/min-cut | NOT RUN | No remediation is proposed for a vendor documentation example |

Do not count this example as an independent production policy, a stock-image policy, or a compiler-validated external policy.

## Reproduction

From a source checkout with the project's test dependencies installed:

```bash
python -m pytest -q tests/test_external_qnx_documentation_policy.py
```

Verify the committed fixture digest:

```bash
sha256sum tests/fixtures/external/qnx8_secpol_utility_example.secpol
```

The expected digest is:

```text
9a8f3631d85469d15e7265c811cbfaf8282fdff8fb387499cf3d8af3c9b17302  qnx8_secpol_utility_example.secpol
```

## Sources

1. QNX, [`secpol` — QNX SDP 8.0 Utilities Reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html), especially “Filtering examples, based on a specific policy” and the `settype` filter output.
2. QNX, [Security policy language — QNX SDP 8.0 System Security Guide](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html), for policy syntax and ability semantics.
3. QNX, [`secpolcompile` — QNX SDP 8.0 Utilities Reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolcompile.html), for the host-side compilation workflow.

---

**Scope statement:** This document establishes an auditable compatibility check against a vendor-published QNX 8.0 documentation example. It does not establish independent validation against a real deployed external QNX policy. Obtaining such a policy with provenance and redistribution permission remains future work.
