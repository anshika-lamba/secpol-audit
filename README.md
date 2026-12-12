# secpol-audit

[![CI](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml)

[![Watch the demo](https://img.youtube.com/vi/ZX6sqArk2JQ/hqdefault.jpg)](https://www.youtube.com/watch?v=ZX6sqArk2JQ)

**secpol-audit finds multi-hop `.secpol`/`.ifs` privilege paths, proves kernel behavior on booted QNX 8.0 via `libsecpolev`, verifies its engine-generated minimal-cut fix on target, and exposes 13 confined read-only tools to AI agents over MCP.**

## Start here

- **[Blast-Radius Explorer](https://anshika-lamba.github.io/secpol-audit/blast-explorer.html)** — trace reachable security types and inspect each edge's evidence level.
- **[Policy Assurance Workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html)** — inspect findings, vulnerable/fixed captures, evidence records and remediation proposals.
- **[`secpol-audit-mcp` (13 Read-Only MCP Tools)](docs/MCP.md)** — zero-dependency JSON-RPC 2.0 `stdio` server (protocol revision `2025-06-18`) for Claude Desktop and VS Code Copilot; strict `--workspace` confinement rejects traversal and symlink escapes with `SECURITY_ERROR`; outputs are redacted and bounded to 64 KB. It exposes 3 resources and 5 prompts. Optional CLI narrative synthesis is available with `secpol-audit explain --provider anthropic`; the MCP server itself does not call a model.
- **[External QNX Policy Audits](docs/EXTERNAL_POLICY_AUDITS.md)** — four audited inputs: QNX `secpolgenerate` output, a QNX SDP 8.0 vendor documentation fixture (passed `secpolcompile` in Run 53), and two pinned third-party QNX policies. Host-side static remediation removes two one-hop escalation paths in the pinned Prudence Rover snapshot while preserving all 13 review edges. Separately, Run 56 booted the pinned Prudence-Rover policy in the QNX 8.0 QEMU workflow; this does not mean the static-remediated third-party snapshot was compiled or booted.
- **PyPI 10-second demo:** `python -m pip install secpol-audit && secpol-audit demo --quick`

[Product overview](https://anshika-lamba.github.io/secpol-audit/) · [QNX codelab](https://anshika-lamba.github.io/secpol-audit/codelab/) · [Architecture and code map](docs/ARCHITECTURE.md) · [For judges](docs/JUDGE_GUIDE.md) · [Submission and evidence notes](docs/SUBMISSION.md) · [MCP server](docs/MCP.md) · [External audits](docs/EXTERNAL_POLICY_AUDITS.md)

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

## How to use the product

<details open>
<summary><strong>1. Explore the blast radius</strong></summary>

Open the [Blast-Radius Explorer](https://anshika-lamba.github.io/secpol-audit/blast-explorer.html). Choose a starting security type and inspect the reachable types and paths. Treat the labels as part of the result: a static relationship is not automatically a runtime-observed relationship.
</details>

<details>
<summary><strong>2. Investigate the evidence and proposed fix</strong></summary>

Open the [Policy Assurance Workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html). Inspect the findings, the vulnerable and fixed captures, the remediation proposal and its diff. The tool proposes changes for review; it does not silently deploy a production policy.
</details>

<details>
<summary><strong>3. Verify what happened on QNX</strong></summary>

The target-side probes record selected syscall outcomes. A separate sentry consumes QNX security events through `libsecpolev`. The verifier correlates records under explicit PID and completeness rules. Inspect the [Run 54 artifact index](evidence/run_54/ARTIFACT_INDEX.json) and [raw QEMU captures](evidence/qemu_logs/).
</details>

<details>
<summary><strong>4. Connect an AI coding agent</strong></summary>

Install the package, then configure Claude Desktop or VS Code Copilot to launch the read-only MCP server with a confined workspace:

```bash
secpol-audit-mcp --workspace /path/to/repo
```

The server exposes 13 read-only tools, 3 resources and 5 prompts over JSON-RPC 2.0 `stdio`. Paths are confined to the selected workspace; see [MCP setup, inventory and security controls](docs/MCP.md).
</details>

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
| `vscode-extension/` | VS Code integration for policy analysis, path exploration, Build Doctor, remediation review and MCP setup; built and checked in CI. |

For the full data-flow diagram, file-level entry points, generator relationships and trust boundaries, see **[Architecture and code map](docs/ARCHITECTURE.md)** or the shorter **[reviewer map](docs/REVIEWER_MAP.md)**.

## Why this project

I started with a question while exploring QNX security policies: a process can be denied access directly, but what happens if it can become another process, and that process can become something else? Individual permissions can look reasonable while their composition creates a path worth investigating.

I wanted to test more than a graph prediction: could I follow a suspected path through a running QNX system, compare the probe result with kernel security events, and then test whether a policy change blocked the same transition?

That question became secpol-audit. It is a reproducible demonstration and analysis tool—not a report of a real-world vehicle compromise.

---

**Find the path. Prove the boundary. Review the fix.**
