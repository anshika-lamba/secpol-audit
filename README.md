# secpol-audit

[![CI](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml)

**See what a compromised QNX process can reach. Then verify what the running system actually allowed.**

`secpol-audit` is a QNX Neutrino 8.0 security-policy analysis and runtime-evidence tool. It follows multi-hop privilege paths across process types, probes selected operations on a real QNX target (currently QEMU x86_64 TCG), and correlates syscall outcomes with QNX security events. It helps engineers understand a possible blast radius, evaluate a policy change, and inspect evidence for the result.

> **The central distinction:** a path predicted by static analysis is not proof that a running process traversed it. A syscall result is not, by itself, proof of a matching kernel event. The tool reports these as separate evidence levels.

## Start here

- **[Product overview](https://anshika-lamba.github.io/secpol-audit/)** — a short explanation and interactive scenario.
- **[Blast-Radius Explorer](https://anshika-lamba.github.io/secpol-audit/blast-explorer.html)** — inspect a process's reachable paths and their evidence.
- **[Policy Assurance Workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html)** — explore analysis, remediation, runtime records and receipts.
- **[QNX 8.0 codelab](https://anshika-lamba.github.io/secpol-audit/codelab/)** — build, probe, observe, audit, remediate and verify a resource-manager policy.
- **[Architecture and code map](docs/ARCHITECTURE.md)** — follow the data from policy input to QNX evidence.
- **[Submission and evidence notes](docs/SUBMISSION.md)** — detailed results, scope and limitations.

## The problem in one picture

A policy may look restrictive when each rule is inspected separately, while the composition of its type transitions permits a process to reach a more privileged domain.

```mermaid
flowchart TD
    A["ivi_ui_t<br/>compromised process"] -->|"settypeid permitted"| B["diag_helper_t<br/>intermediate helper"]
    B -->|"settypeid permitted"| C["can_hal_t<br/>hardware-facing domain"]
    C --> D["Potential privileged operation"]
    style A fill:#7f1d1d,color:#fff
    style C fill:#7f1d1d,color:#fff
    style D fill:#7f1d1d,color:#fff
```

The example is a policy path, not a claim that every deployment has these exact process types. The shipped M3 scenario and its QNX 8.0 captures provide the concrete demonstration.

## How secpol-audit works

```mermaid
flowchart LR
    A[".secpol + .ifs"] --> B["Parse and model"]
    B --> C["Multi-hop reachability"]
    C --> D["Expected probe schedule"]
    D --> E["QNX 8.0 syscall probes"]
    E --> F["PID-correlated libsecpolev events"]
    C --> G["Remediation preview"]
    G --> H["Candidate policy"]
    H --> E
    F --> I["Evidence-aware report"]
    E --> I
```

1. **Understand the policy.** Parse QNX security-policy and boot-image inputs; model types, abilities, transitions and relevant resource-manager relationships.
2. **Find possible paths.** Enumerate transitive privilege paths and show which policy declarations create each edge.
3. **Probe selected operations.** Run independent QNX-native probes and record structured syscall outcomes.
4. **Correlate kernel evidence.** Capture QNX 8.0 security events and match them to probe processes by PID.
5. **Evaluate a fix.** Preview policy changes, inspect the diff, and compare vulnerable and hardened captures.

### Evidence levels

| Label | What it means |
|---|---|
| `STATIC_ONLY` | Policy analysis predicts a path; no matching runtime probe is established. |
| `SYSCALL_ONLY_UNOBSERVABLE` | A probe returned a result, but no matching kernel event was correlated. |
| `OBSERVED_AND_CORRELATED` | A probe result is matched to the corresponding QNX security event by PID. |

A missing event is not silently converted into a denial. A complete capture can still demonstrate an unsafe policy: **completeness describes the evidence, not the security of the policy.**

## What is demonstrated

The committed target captures were produced on **QNX Neutrino 8.0 under QEMU x86_64 TCG**. They are not physical-hardware measurements or production deployment claims.

The M3 sentry lineage capture records a two-hop process chain:

```text
ivi_ui_t  --settypeid-->  diag_helper_t  --settypeid-->  can_hal_t
PID 16388                 PID 20485                    PID 20486
```

The M3 capture records the second hop as granted. The separate M0 clean capture records the first transition denied with `EPERM`. Independent blast-probe captures are a different evidence set; the lineage logs and independent edge probes must not be conflated.

The latest live QNX workflow (Run #48) completed successfully. It built and booted the codelab resource manager, checked allowed attach/client open/policy denial, ran independent blast verification and the 12-type ADAS policy-model probes, captured `secpolgenerate` output, inspected QNX security-event logs, and generated and verified a signed build-provenance attestation. See the [Run #48 workflow](https://github.com/anshika-lamba/secpol-audit/actions/runs/47307920248) and [submission evidence notes](docs/SUBMISSION.md).

## Try it locally

Requires Python 3.10+. The core host package uses the standard library; development tests require the `dev` extra.

```bash
python -m venv .venv
# macOS / Linux
source .venv/bin/activate
# Windows cmd
# .venv\Scripts\activate.bat

python -m pip install -e ".[dev]"

# Check a policy and its boot-image wiring
secpol-audit check examples/adas_12svc.secpol --ifs examples/adas_12svc.ifs

# See transitive privilege paths
secpol-audit paths examples/adas_12svc.secpol --ifs examples/adas_12svc.ifs

# Run the shipped demonstration
secpol-audit demo

# Verify committed evidence offline (no QNX SDP needed)
make verify-offline

# Run host tests
pytest -q
```

A clean policy check exits `0`; policy findings exit `1`; command, parsing or internal errors exit `2`. An internal error is never reported as a policy finding.

## Optional interfaces

- **Web API:** install `python -m pip install -e ".[web]"`, then run `secpol-audit-web --workspace . --host 127.0.0.1 --port 8765`.
- **MCP server:** `secpol-audit-mcp --workspace .` (read-only).
- **Terminal UI:** `secpol-audit-tui --workspace .`.
- **VS Code extension:** source and build instructions are in `vscode-extension/`.

The web API binds to loopback by default. Do not expose workspace-inspection endpoints publicly without authentication and deployment controls.

## Repository map

| Directory | What belongs there |
|---|---|
| `secpol_audit/` | Policy/IFS parsing, graph analysis, checks, remediation, evidence verification and service layer. |
| `qnx_demo/` | QNX-native C probes, sentry, resource-manager demo, IFS templates and vulnerable/fixed policies. |
| `harness/` | QEMU build/run orchestration, capture verification, manifest tooling and UI generators. |
| `docs/` | Published landing page, workbench, blast explorer, codelab and reviewer documentation. |
| `web-dashboard/` | Offline workbench source/template. |
| `evidence/` | Committed QEMU logs, completeness records, provenance receipts and checksums. |
| `tests/` | Unit, regression, adversarial, CLI, C-parser and evidence-replay tests. |
| `vscode-extension/` | VS Code integration source. |

For the dependency flow between these directories, see [the architecture and code map](docs/ARCHITECTURE.md).

## Scope and limitations

- **Target:** committed live evidence is QNX Neutrino 8.0 on QEMU x86_64 TCG. AArch64 work is a cross-compile smoke test, not a boot/runtime-parity claim.
- **Static analysis:** the analyzer models supported policy constructs; QNX's own tools remain authoritative for compilation and target behaviour.
- **Runtime evidence:** syscall outcomes and kernel-event correlation are distinct. The absence of a correlated event is reported as unobservable, not proof of denial.
- **Remediation:** generated changes are proposals that must be inspected and verified. The tool does not silently rewrite a production policy.
- **Provenance:** hashes and signed workflow attestations improve traceability, but do not prove physical-hardware correctness or policy safety.
- **Certification:** this project does not claim formal policy correctness, production readiness, or ISO 26262 / safety certification.

## License

MIT. See [LICENSE](LICENSE).
