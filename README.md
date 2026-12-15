# secpol-audit

[![CI](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml)

[![Watch the demo](https://img.youtube.com/vi/Q2p0Yi9abw8/hqdefault.jpg)](https://youtu.be/Q2p0Yi9abw8)

**secpol-audit audits QNX 8.0 `.secpol`/`.ifs` policies, separates type-transition escalation from IPC access to privileged endpoints, verifies selected operations against live QNX kernel events, and produces reviewable weighted-cut remediation candidates.**

## For judges

The two external policy inputs are presented before the project's own demonstration policy so reviewers can distinguish independent source material from the authored scenario.

| Policy input | Audit result | Evidence boundary |
|---|---|---|
| [QNX SDP 8.0 Utilities Reference example](tests/fixtures/external/qnx8_secpol_utility_example.secpol) | Parser compatibility checked; the exact fixture passed QNX 8.0 `secpolcompile` in [Run 53](https://github.com/anshika-lamba/secpol-audit/actions/runs/48699358432). | Vendor documentation excerpt; no image boot or runtime-enforcement claim. |
| [Pinned Prudence Rover policy](tests/fixtures/external/prudence_rover_qnx8_merged_policy.secpol) | Static audit found two one-hop type-transition paths; the host remediation output removed those paths while preserving 13 review edges. The original pinned snapshot was separately booted in [Run 56](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522). | The remediated third-party copy has **not** been compiled or booted. The runtime run applies to the original pinned snapshot, not the remediated copy. |
| [M3 sentry demonstration policy](qnx_demo/mutants/M3_sentry_escalate.secpol) | Project-authored two-hop scenario used to exercise process lineage and QNX event correlation. | Demonstration fixture, not an external/customer policy or a real vehicle compromise. |

Full scope, provenance, hashes and limitations: [External QNX policy audits](docs/EXTERNAL_POLICY_AUDITS.md).

## The three-step CI loop

1. **Audit** — parse the `.secpol` policy and `.ifs` boot wiring; report type-transition escalation chains separately from static IPC deputy candidates.
2. **Verify** — compile with QNX `secpolcompile`, build IFS images with `mkifs`, boot QNX Neutrino 8.0 under QEMU x86_64 TCG, and correlate selected probe outcomes with `libsecpolev` kernel events.
3. **Remediate** — generate a reviewable weighted-cut policy candidate using the Edmonds–Karp-based engine, then compile and boot the engine-generated output in the QNX workflow. The cut is computed over the modeled transition graph; it is not a proof of globally optimal remediation or production safety.



**Live evidence:** [QNX 8.0 QEMU workflow](.github/workflows/qemu-sentry.yml) · [Latest successful live run — Run 56](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522) · [Host CI workflow](.github/workflows/ci.yml). The Run 56 link is the last successful run before the IPC and build-stamp changes in this branch; replace it with the new green run after merge.

## QNX-Specific Technologies Map

| QNX technology | Where this project uses or models it |
|---|---|
| `secpolcompile` | [Live differential-oracle and vendor-fixture compile](.github/workflows/qemu-sentry.yml#L83-L95) · [policy compilation rules](qnx_demo/Makefile#L59-L74) |
| `secpolgenerate` | [QNX boot capture](qnx_demo/secpolgen_capture.ifs#L16-L45) · [capture extraction](harness/extract_secpolgen.py) |
| `libsecpolev` | [Sentry library included in the QNX IFS](qnx_demo/build_sentry.ifs.in#L38-L48) · [native event ingestion](qnx_demo/secpol_sentry.c#L36-L36) · [event collection and PID/type attribution](qnx_demo/secpol_sentry.c#L237-L326) |
| `mkifs` | [QNX live image-build workflow](.github/workflows/qemu-sentry.yml#L83-L95) · [IFS build targets](qnx_demo/Makefile#L81-L129) |
| `settypeid` | [Type-transition edge modeling](secpol_audit/paths.py#L274-L368) · [QNX target-side probe](qnx_demo/kprobe.c#L174-L216) |
| `procmgr_ability` | [Policy ability parsing and regression coverage](tests/test_parser_secpol.py#L218-L238). This is parser/policy coverage, not a claim that the demo invokes the C API directly. |
| `channel_connect` | [Separate IPC candidate pass](secpol_audit/paths.py#L348-L368) · [QNX `name_open()` probe](qnx_demo/kprobe.c#L221-L249) |

New QEMU serial logs emitted by the harness include the QNX guest's `uname -a` output and a harness provenance header. QNX SDP 8.0's [documented `secpolcompile` syntax](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolcompile.html) has no version switch; the harness therefore records the installed SDP baseline and the resolved compiler binary's SHA-256 rather than inventing a version string.

[Product overview](https://anshika-lamba.github.io/secpol-audit/) · [QNX codelab](https://anshika-lamba.github.io/secpol-audit/codelab/) · [Architecture and code map](docs/ARCHITECTURE.md) · [For judges](docs/JUDGE_GUIDE.md) · [Submission and evidence notes](docs/SUBMISSION.md) · [External audits](docs/EXTERNAL_POLICY_AUDITS.md)

---

## Architecture at a glance

This is the actual system data flow—not just the three-node attack scenario. The host-side policy model and QNX-side runtime capture remain separate until evidence verification correlates probe results with kernel security events.

![secpol-audit architecture: host-side policy analysis and QNX runtime evidence converge through PID-based correlation into the Explorer and Workbench](docs/assets/secpol-audit-architecture.svg)

[Open the full architecture and code map](docs/ARCHITECTURE.md).

## The demonstrated path

A process may be denied a direct connection while its allowed type transitions compose into an indirect path:

```text
ivi_ui_t
  └─ settypeid → diag_helper_t
       └─ settypeid → can_hal_t
```

The demonstrated vulnerable QNX 8.0 QEMU scenario records a two-hop process lineage:

```text
ivi_ui_t (PID 16388)
  └─ settypeid → diag_helper_t (PID 20485)
       └─ settypeid → can_hal_t (PID 20486)
```

The separate fixed-policy experiment blocks the second transition with `EPERM`. These are separate captures, not one continuous before/after trace.

**Important boundary:** `can_hal_t` is a protected demonstration service endpoint. This project does not demonstrate physical CAN-bus access, steering/braking control, or compromise of a real vehicle. The committed runtime evidence is QNX Neutrino 8.0 under QEMU x86_64 TCG, not physical hardware.

## What the evidence labels mean

| Label | What is established | What is not established |
|---|---|---|
| `STATIC_ONLY` | The supported policy model predicts a relationship or path. | That a process attempted it or the kernel accepted it. |
| `SYSCALL_ONLY_UNOBSERVABLE` | A target probe returned an outcome, but no matching kernel-event witness was correlated. | A kernel-event-confirmed result. |
| `OBSERVED_AND_CORRELATED` | A probe result was matched to a corresponding QNX security event under the verifier's rules. | Physical-hardware behaviour or universal policy safety. |

A missing event is not proof of denial. A complete capture means its declared evidence contract was satisfied; it does not mean the policy is secure.

## What is actually validated

The canonical committed QNX capture is [Run 54](https://github.com/anshika-lamba/secpol-audit/actions/runs/48700070161), captured from source commit `99f64f6` by a path-filtered push to `main` (the workflow also supports manual dispatch). Its oracle exercise covered 10 `secpolcompile` cases and 49 `mkifs` cases, with 14 conservative rejections and zero silent disagreements, parser crashes or `mkifs` execution errors. These are compiler/oracle cases, **not 59 production policies**. Run 54 also booted the engine-generated fixed policy: direct access was denied, the first transition succeeded, and the second transition was denied with `EPERM` from the first-hop child process.

Run 54 also exercised the engine-generated remediation candidate, resource-manager behaviour, independent blast probes and sentry lineage. Read the [evidence notes](docs/SUBMISSION.md) for the exact boundaries and provenance.

The later [Run 56 validation](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522) passed the full QNX-enabled workflow on merge commit `e7ed7fb`. It revalidated the engine-generated remediation output, booted the pinned Prudence-Rover third-party policy, exercised the codelab resource manager, ran independent blast and ADAS policy-model probes, captured `secpolgenerate` output, and verified the build-provenance receipt and GitHub-signed attestation. Run 56's durable metadata index is committed at [`evidence/run_56/`](evidence/run_56/), including artifact IDs, archive digests and expiry dates. The seven ZIP payloads and extracted raw logs/images are still Actions-hosted, not committed; Run 54 remains the latest committed canonical raw evidence index. The ADAS run completed its 16/16 scheduled probes, but some relationships remain `STATIC_ONLY` rather than runtime-probed. See [Run 56 evidence notes](docs/SUBMISSION.md#run-56-latest-successful-workflow-validation) for exact scope.

Known limits:
- Runtime demonstration: QEMU x86_64 TCG; AArch64 was cross-compiled, not booted.
- The parser models supported QNX policy/build constructs; it does not replace `secpolcompile` or `mkifs`.
- The ADAS fixture is a 12-type policy model, not twelve independent production services.
- The browser graph visualizes analysis/evidence data; it is not a live kernel graph.

## Install and run

Requirements: Python 3.10+.

### Standalone CLI and six-step demo (PyPI)

Install and run the six-step fail-closed demo from any empty directory, without cloning the repository:

```bash
python -m pip install secpol-audit && secpol-audit demo --quick
```

The wheel bundles a historical Run 48 replay fixture (policy inputs, manifest, artifact index, and indexed-log archive). That packaged fixture is intentionally distinct from the latest live capture index, Run 54. Missing or mismatched evidence still fails closed.

For source-checkout development, use:

```bash
git clone https://github.com/anshika-lamba/secpol-audit.git
cd secpol-audit
python -m pip install -e ".[dev,quality]"
secpol-audit demo --quick
pytest -v
```

Use `secpol-audit demo --root PATH --quick` to select another source checkout explicitly. The bundled demo replays QNX 8.0 QEMU evidence; it does not boot QNX or claim physical-hardware validation.

To replay committed evidence offline (no QNX boot):

```bash
make verify-offline
```

## Codebase map

| Directory | What lives there |
|---|---|
| `secpol_audit/` | Host parser, policy model, reachability, remediation, verification and service layer; `mcp_server/` provides the read-only MCP server. |
| `qnx_demo/` | QNX-native probes, sentry, resource-manager exercise, policy variants and IFS templates. |
| `harness/` | QEMU orchestration, capture verification, evidence manifests and UI generators. |
| `evidence/` | Committed QEMU logs, completeness records, provenance receipts and checksums. |
| `web-dashboard/` | Workbench source/template. |
| `docs/` | Published product pages, Explorer, Workbench, codelab and reviewer documentation. |
| `tests/` | Unit, adversarial, parser, CLI, browser and evidence-replay tests. |
| `vscode-extension/` | Optional VS Code integration; built and checked in CI. |

For the full data-flow diagram, file-level entry points, generator relationships and trust boundaries, see **[Architecture and code map](docs/ARCHITECTURE.md)** or the shorter **[reviewer map](docs/REVIEWER_MAP.md)**.

## Optional integrations

The core Audit → Verify → Remediate workflow is available through the CLI and GitHub Actions. These interfaces are optional ways to inspect or integrate its results:

- **Browser surfaces:** [Blast-Radius Explorer](https://anshika-lamba.github.io/secpol-audit/blast-explorer.html) and [Policy Assurance Workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html).
- **Terminal UI:** `secpol-audit-tui` for an interactive local view.
- **VS Code extension:** [extension source](vscode-extension/) for editor-based policy analysis and remediation review.
- **MCP server:** [setup and security model](docs/MCP.md); launches with `secpol-audit-mcp --workspace /path/to/repo` and exposes confined read-only tools.

These integrations do not replace the policy parser, QNX compiler/image build, target-side probes, or evidence verifier.

## Why this project

I started with a question while exploring QNX security policies: a process can be denied access directly, but what happens if it can become another process, and that process can become something else? Individual permissions can look reasonable while their composition creates a path worth investigating.

I wanted to test more than a graph prediction: could I follow a suspected path through a running QNX system, compare the probe result with kernel security events, and then test whether a policy change blocked the same transition?

That question became secpol-audit. It is a reproducible demonstration and analysis tool—not a report of a real-world vehicle compromise.

---

**Find the path. Prove the boundary. Review the fix.**
