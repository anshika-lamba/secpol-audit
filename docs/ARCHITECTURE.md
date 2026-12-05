# Architecture and code map

![secpol-audit system architecture: host-side policy analysis and QNX runtime evidence collection converge through PID-based correlation into an evidence-aware report](assets/secpol-audit-architecture.svg)

The rendered diagram above is the quick visual overview. The Mermaid source below remains available for readers who want to inspect or adapt the flow.


## Follow one finding through the repository

The tool has two evidence-producing sides: a host-side policy model and a QNX-side runtime harness. They meet in the evidence-aware report.

```mermaid
flowchart TB
    subgraph HOST["Host-side analysis"]
      P[".secpol / .ifs inputs"] --> PARSE["secpol_audit parser + IR"]
      PARSE --> GRAPH["Reachability and blast-radius analysis"]
      GRAPH --> FIX["Remediation preview / policy diff"]
      GRAPH --> SCHED["Expected probe schedule"]
    end
    subgraph TARGET["QNX Neutrino 8.0 target (QEMU x86_64 TCG)"]
      SCHED --> PROBE["kprobe.c: independent syscall probes"]
      SENT["secpol_sentry.c"] --> EVENTS["libsecpolev security-event capture"]
      PROBE --> RESULTS["Structured probe records"]
    end
    RESULTS --> CORR["PID-based evidence correlation"]
    EVENTS --> CORR
    GRAPH --> REPORT["Evidence-aware report"]
    FIX --> REPORT
    CORR --> REPORT
    REPORT --> UI["Blast Explorer / Workbench"]
```

This is a conceptual data-flow map. It does not imply that every static relationship has a runtime witness. The report preserves the evidence level for each relationship.

## Codebase map

| Path | Responsibility | Important entry points |
|---|---|---|
| `secpol_audit/` | Host-side policy parsing, intermediate representation, reachability, remediation, verification and service APIs. | `ir.py`, parser modules, path/blast analysis and service layer. |
| `qnx_demo/` | Target-side C programs and QNX build inputs. | `kprobe.c`, `secpol_sentry.c`, resource-manager demo, policy variants and IFS templates. |
| `harness/` | QNX builds/QEMU boots, capture verification, manifests and browser generators. | QEMU runner, `verify_*.py`, `generate_dashboard.py`, `generate_blast_explorer.py`. |
| `evidence/` | Committed target logs and verification metadata. | `qemu_logs/`, blast completeness records and provenance data. |
| `web-dashboard/` | Source/template for the offline-first workbench. | `index.html`; generated from the service layer. |
| `docs/` | GitHub Pages product surfaces and reviewer documentation. | `index.html`, `workbench.html`, `blast-explorer.html`, `codelab/`, `SUBMISSION.md`. |
| `tests/` | Host tests, adversarial cases, parser tests, browser checks and offline evidence replay. | pytest suite and browser smoke scripts. |
| `vscode-extension/` | VS Code integration source. | Extension package and TypeScript sources. |

## What generates what?

```mermaid
flowchart LR
    SERVICE["secpol_audit service layer"] --> GENW["harness/generate_dashboard.py"]
    GENW --> TEMPLATE["web-dashboard/index.html"]
    GENW --> PUBLISHED["docs/workbench.html"]
    BLAST["Blast analysis + evidence fixtures"] --> GENB["harness/generate_blast_explorer.py"]
    GENB --> EXPLORE["docs/blast-explorer.html"]
    LANDING["docs/index.html"] -. "maintained separately" .-> SITE["GitHub Pages"]
    PUBLISHED --> SITE
    EXPLORE --> SITE
```

Do not hand-edit generated workbench or explorer HTML without updating its generator/source. The landing page is maintained separately. CI regenerates the workbench and explorer and checks the generated outputs.

## Three evidence layers

1. **Static policy model:** declarations and transitions imply that a path may be reachable.
2. **Syscall probe:** a QNX process attempts a selected operation and records its return value and errno.
3. **Kernel-event correlation:** the QNX security-event stream contains a matching event attributed to the probe PID.

Only the third layer supports `OBSERVED_AND_CORRELATED`. Static findings remain useful without runtime evidence, but must not be presented as runtime observations.

## Trust boundaries

- The host parser models supported QNX policy/buildfile constructs; it is not a replacement for `secpolcompile` or `mkifs`.
- QEMU TCG is the demonstrated target environment. It is not physical QNX hardware.
- The browser topology is a view of analysis/evidence data, not a live kernel graph.
- A successful remediation preview is not enough: compilation and target-side verification are separate gates.
- SHA-256 manifests detect changes relative to the recorded manifest. A GitHub-signed workflow attestation adds workflow provenance, but neither proves physical-hardware correctness or policy safety.
