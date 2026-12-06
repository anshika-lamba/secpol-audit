# secpol-audit

[![CI](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml)

**A QNX security policy can block a direct connection and still permit an indirect path through another process type. Can you find that path, prove what the running system did, and verify the fix?**

secpol-audit helps answer that question. It analyzes QNX Neutrino 8.0 security-policy relationships, maps transitive privilege paths, checks selected operations on a QNX target, correlates probe results with kernel security events, and helps reviewers inspect a proposed policy change.

You do not need to understand the parser to understand the product. Start with the two visual tools:

- **[Open the Blast-Radius Explorer](https://anshika-lamba.github.io/secpol-audit/blast-explorer.html)** — follow a path from a starting security type and inspect the evidence attached to its edges.
- **[Open the Policy Assurance Workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html)** — inspect findings, vulnerable/fixed captures, evidence records and remediation.

[Product overview](https://anshika-lamba.github.io/secpol-audit/) · [QNX codelab](https://anshika-lamba.github.io/secpol-audit/codelab/) · [Architecture and code map](docs/ARCHITECTURE.md) · [Submission and evidence notes](docs/SUBMISSION.md)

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

The target-side probes record selected syscall outcomes. A separate sentry consumes QNX security events through `libsecpolev`. The verifier correlates records under explicit PID and completeness rules. Inspect the [Run 48 evidence index](evidence/run_48/README.md) and [raw QEMU captures](evidence/qemu_logs/).
</details>

## What the evidence labels mean

| Label | What is established | What is not established |
|---|---|---|
| `STATIC_ONLY` | The supported policy model predicts a relationship or path. | That a process attempted it or the kernel accepted it. |
| `SYSCALL_ONLY_UNOBSERVABLE` | A target probe returned an outcome, but no matching kernel-event witness was correlated. | A kernel-event-confirmed result. |
| `OBSERVED_AND_CORRELATED` | A probe result was matched to a corresponding QNX security event under the verifier's rules. | Physical-hardware behaviour or universal policy safety. |

A missing event is not proof of denial. A complete capture means its declared evidence contract was satisfied; it does not mean the policy is secure.

## What is actually validated

The canonical committed QNX capture is [Run 48](https://github.com/anshika-lamba/secpol-audit/actions/runs/47307920248). Its oracle exercise covered 10 `secpolcompile` cases and 49 `mkifs` cases, with 14 conservative rejections and zero silent disagreements, parser crashes or `mkifs` execution errors. These are compiler/oracle cases, **not 59 production policies**.

The Run 48 workflow also exercised the engine-generated remediation candidate, resource-manager behaviour, independent blast probes and sentry lineage. Read the [evidence notes](docs/SUBMISSION.md) for the exact boundaries and provenance.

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

The wheel bundles the minimal canonical Run 48 policy inputs, manifest, artifact index, and indexed-log archive. Missing or mismatched evidence still fails closed.

For source-checkout development, use:

```bash
git clone https://github.com/anshika-lamba/secpol-audit.git
cd secpol-audit
python -m pip install -e ".[dev,quality]"
secpol-audit demo --quick
pytest -v
```

Use `secpol-audit demo --root PATH --quick` to select another source checkout explicitly. The bundled demo replays QNX 8.0 QEMU evidence; it does not boot QNX or claim physical-hardware validation.

### Full demo & Run 48 evidence replay (requires source checkout)

`secpol-audit demo` verifies the committed Run 48 QNX 8.0 evidence archive. It fails closed when the required `evidence/` directory and repository files are absent, so run it from a source clone:

```bash
git clone https://github.com/anshika-lamba/secpol-audit.git
cd secpol-audit
pip install .
secpol-audit demo --quick
```

Alternatively, pass `--root PATH` to point the demo at an existing source checkout.

For contributor development, install the development extras and run the test suite:

```bash
python -m pip install -e ".[dev]"
pytest -q
```

To replay committed evidence offline (no QNX boot):

```bash
make verify-offline
```

## Codebase map

| Directory | What lives there |
|---|---|
| `secpol_audit/` | Host parser, policy model, reachability, remediation, verification and service layer. |
| `qnx_demo/` | QNX-native probes, sentry, resource-manager exercise, policy variants and IFS templates. |
| `harness/` | QEMU orchestration, capture verification, evidence manifests and UI generators. |
| `evidence/` | Committed QEMU logs, completeness records, provenance receipts and checksums. |
| `web-dashboard/` | Workbench source/template. |
| `docs/` | Published product pages, Explorer, Workbench, codelab and reviewer documentation. |
| `tests/` | Unit, adversarial, parser, CLI, browser and evidence-replay tests. |
| `vscode-extension/` | Optional editor integration. |

For the full data-flow diagram, file-level entry points, generator relationships and trust boundaries, see **[Architecture and code map](docs/ARCHITECTURE.md)** or the shorter **[reviewer map](docs/REVIEWER_MAP.md)**.

## Why this project

I started with a question while exploring QNX security policies: a process can be denied access directly, but what happens if it can become another process, and that process can become something else? Individual permissions can look reasonable while their composition creates a path worth investigating.

I wanted to test more than a graph prediction: could I follow a suspected path through a running QNX system, compare the probe result with kernel security events, and then test whether a policy change blocked the same transition?

That question became secpol-audit. It is a reproducible demonstration and analysis tool—not a report of a real-world vehicle compromise.

---

**Find the path. Prove the boundary. Review the fix.**
