# External QNX 8.0 policy corpus

**Status:** source-attributed parser corpus. Parser acceptance is not compiler or runtime validation.

This corpus adds two independently authored public QNX policy snapshots, pinned to immutable upstream commits and preserved byte-for-byte as retrieved.

## Snapshot A — PRUDENCE Rover

| Field | Value |
|---|---|
| Upstream repository | https://github.com/AtlasRoX/Prudence-Rover |
| Immutable source | https://github.com/AtlasRoX/Prudence-Rover/blob/af9c41d997f90582cb1c69f77350d0fc198fa998/qnx/image/prudence.secpol |
| Original path | `qnx/image/prudence.secpol` |
| Local snapshot | `tests/fixtures/external/prudence_rover_qnx8_prudence.secpol` |
| Upstream description | README describes a QNX 8.0 rover demo policy learned using `secpolgenerate` and then manually reduced. |
| Classification | Independently authored hackathon-project policy; not a customer/production deployment or stock QNX policy. This project has not independently reproduced the upstream runtime claim. |

## Snapshot B — QNX-Ephemeral-V2V J24

| Field | Value |
|---|---|
| Upstream repository | https://github.com/jiarong0423/ephemeral-v2v-qnx |
| Immutable source | https://github.com/jiarong0423/ephemeral-v2v-qnx/blob/1929e065e8d338a91f3f38650d980110951fe181/boot/qnx_target/secpol/j24_policy.txt |
| Original path | `boot/qnx_target/secpol/j24_policy.txt` |
| Local snapshot | `tests/fixtures/external/ephemeral_v2v_qnx8_j24_policy.txt` |
| Upstream description | README and policy comments describe QNX 8.0.6, `secpolcompile`, and a policy-enforced QEMU boot. |
| Classification | The policy comments label it a draft/candidate. Upstream claims are not independently reproduced by this project; it is not certified. |

## Reproducible static audit reports

The repository now includes `scripts/audit_external_qnx_policies.py`, which runs the supported host-side analyzer and remediation workflow against both pinned snapshots. It writes:

- `prudence-rover.json` — findings, graph edges, escalation paths, remediation result, and a fresh post-remediation analysis for Snapshot A.
- `ephemeral-v2v-j24.json` — the same report structure for Snapshot B.
- `index.json` — a combined, schema-versioned report with both policy records.

Run it from the repository root:

```bash
python scripts/audit_external_qnx_policies.py --output-dir artifacts/external-policy-audits
```

CI runs this command and uploads the generated directory as the `external-qnx-policy-audits` Actions artifact. The report records three explicit invariants per policy: remediation reports zero residual escalation chains; reparsing and reanalyzing the fixed text finds no escalation paths; and all pre-existing review-only edges remain present after remediation. The regression test is `tests/test_external_qnx_policy_report.py`.

**Interpretation boundary:** these are reproducible static-analysis and proposed-remediation reports. They do not establish that either external snapshot was compiled with QNX `secpolcompile`, booted under enforcement, or independently reproduced from upstream runtime claims. A zero-escalation post-remediation report is a result within this analyzer's supported model, not proof of policy security.

## Validation performed here

The regression tests parse each pinned snapshot with `parse_secpol_file` and assert selected declared types. A passing test establishes only that this parser accepted the snapshot and exposed those declarations. It does **not** establish that this project ran QNX `secpolcompile`, booted either exact snapshot, independently reproduced upstream runtime claims, or proved the policy secure, complete, production-deployed, or certified.

Do not conflate this corpus with the existing project-generated `secpolgenerate` capture or the QNX documentation grammar fixture. Those have separate provenance and validation boundaries in [EXTERNAL_POLICY_AUDITS.md](EXTERNAL_POLICY_AUDITS.md).

## Reproduction

```bash
python -m pytest -q tests/test_external_qnx_policy_corpus.py
```
