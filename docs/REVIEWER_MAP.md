# Reviewer map: understand secpol-audit in two minutes

This page is the short route for someone reviewing the project for the first time. It is a navigation aid, not a replacement for the detailed [architecture document](ARCHITECTURE.md).

## Run the reproducible host demo

If you have Python 3.10+ and want to execute the packaged walkthrough before exploring the UI:

```bash
python -m pip install secpol-audit
secpol-audit demo --quick
```

The command runs the six-step, fail-closed walkthrough against bundled, hash-checked QNX 8.0 QEMU evidence. It performs host-side analysis and evidence replay; it does **not** boot QNX, run a fresh QEMU session, or establish physical-hardware behaviour. For a live target exercise, use the [QNX codelab](https://anshika-lamba.github.io/secpol-audit/codelab/).

## Start with the product, not the source tree

1. [Blast-Radius Explorer](https://anshika-lamba.github.io/secpol-audit/blast-explorer.html): inspect the modeled reachability path and evidence labels.
2. [Policy Assurance Workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html): inspect findings, captures and remediation.
3. [Run 54 artifact index](../evidence/run_54/ARTIFACT_INDEX.json): latest committed canonical evidence index.
4. [Run 56 successful QNX workflow](https://github.com/anshika-lamba/secpol-audit/actions/runs/48735800522): latest successful validation; its artifacts are temporary Actions downloads, not a committed `evidence/run_56` directory.
5. [Codelab](https://anshika-lamba.github.io/secpol-audit/codelab/): follow the guided QNX resource-manager exercise.

## One finding through the system

```mermaid
flowchart TB
    subgraph HOST["Host-side analysis"]
      INPUT[".secpol + .ifs"] --> PARSE["secpol_audit parser / IR"]
      PARSE --> GRAPH["Reachability and blast-radius analysis"]
      GRAPH --> FINDINGS["Findings + expected probe schedule"]
      GRAPH --> FIX["Remediation candidate + diff"]
    end
    subgraph QNX["QNX Neutrino 8.0 · QEMU x86_64 TCG"]
      FINDINGS --> PROBES["QNX C probes"]
      PROBES --> SYSCALL["Structured syscall records"]
      SENTRY["secpol_sentry + libsecpolev"] --> EVENTS["Kernel security-event records"]
    end
    SYSCALL --> VERIFY["Evidence verifier + PID correlation"]
    EVENTS --> VERIFY
    GRAPH --> REPORT["Evidence-aware report"]
    FIX --> REPORT
    VERIFY --> REPORT
    REPORT --> UI["Blast Explorer + Workbench"]
```

The diagram is conceptual. It does not imply that every static edge has a runtime witness. The report retains the evidence level for each relationship.

## Codebase map

| Path | Responsibility | Start reading here |
|---|---|---|
| `secpol_audit/` | Host-side policy parsing, intermediate representation, reachability, remediation, verification and service APIs. | `ir.py`, parser modules, path/blast analysis and service layer. |
| `qnx_demo/` | Target-side C probes, sentry, resource-manager demo, policy variants and IFS templates. | `kprobe.c`, `secpol_sentry.c`, resource-manager sources. |
| `harness/` | QNX builds/QEMU boots, capture verification, manifests and browser generators. | QEMU runner, `verify_*.py`, `generate_dashboard.py`, `generate_blast_explorer.py`. |
| `evidence/` | Committed target logs and verification metadata. | `qemu_logs/`, blast completeness records and the Run 54 canonical index. |
| `web-dashboard/` | Source/template for the offline-first Workbench. | `index.html`; generated from the service layer. |
| `docs/` | GitHub Pages product surfaces and reviewer documentation. | `index.html`, `workbench.html`, `blast-explorer.html`, `codelab/`. |
| `tests/` | Host tests, adversarial cases, parser tests, browser checks and offline evidence replay. | pytest suite and browser smoke scripts. |
| `vscode-extension/` | Optional editor integration. | Extension package and TypeScript sources. |

## What generates the browser interfaces?

```mermaid
flowchart LR
    SERVICE["secpol_audit service layer"] --> GENW["harness/generate_dashboard.py"]
    GENW --> SOURCE["web-dashboard/index.html"]
    GENW --> WORKBENCH["docs/workbench.html"]
    BLAST["Blast analysis + fixtures"] --> GENB["harness/generate_blast_explorer.py"]
    GENB --> EXPLORER["docs/blast-explorer.html"]
    LANDING["docs/index.html"] -. "maintained separately" .-> PAGES["GitHub Pages"]
    WORKBENCH --> PAGES
    EXPLORER --> PAGES
```

Do not hand-edit generated Workbench or Explorer HTML without updating its generator/source. CI regenerates both outputs and checks for drift. The landing page is maintained separately.

## Three evidence levels

- **Static policy model:** declarations imply a possible relationship or path.
- **Syscall probe:** a QNX process attempts a selected operation and records return value and errno.
- **Kernel-event correlation:** the QNX security-event stream contains a matching event attributed to the probe PID.

Only the third level supports `OBSERVED_AND_CORRELATED`. A syscall result without a matching event remains uncorrelated; a missing event is not proof of denial.

## Trust boundaries

- The parser models supported QNX policy/buildfile constructs; it is not a replacement for `secpolcompile` or `mkifs`.
- Runtime evidence described here is QEMU x86_64 TCG, not physical QNX hardware.
- AArch64 was cross-compiled, not booted.
- The browser topology is a view of analysis/evidence data, not a live kernel graph.
- A remediation preview is not a boot-tested fix; compilation and target verification are separate gates.
- SHA-256 manifests detect changes relative to recorded hashes. Workflow attestations add provenance, but neither proves physical-hardware correctness or universal policy safety.

## Reviewer checklist

- Can you identify the starting security type and the multi-hop path?
- Can you distinguish static reachability from a correlated target observation?
- Can you open the raw evidence behind a displayed claim?
- Can you inspect the proposed policy diff and its separate verification result?
- Are the QEMU, architecture and demonstration-endpoint limitations visible?

If any answer is unclear, start with the [submission and evidence notes](SUBMISSION.md), then inspect the relevant raw capture.
