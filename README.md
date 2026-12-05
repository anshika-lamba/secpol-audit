# secpol-audit

[![CI](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml)

**Your car's infotainment process cannot directly reach a protected service. Could it reach that service through another security type?**

In the QNX 8.0 demonstration, a process starting as `ivi_ui_t` can follow a two-hop type-transition path through `diag_helper_t` to `can_hal_t`. The project analyzes that transitive path, observes a real QEMU process lineage, and tests a policy change that blocks the second transition.

`can_hal_t` is a protected demonstration service endpoint—not physical CAN hardware. This is a connected-vehicle security scenario, not a claim of a real vehicle or CAN-bus compromise.

secpol-audit is a QNX Neutrino 8.0 security-policy analysis and runtime-evidence toolkit. It combines a deterministic host-side Python analyzer with QNX-native probes, a libsecpolev event observer, evidence verifiers, remediation analysis and reviewer-facing interfaces.

> **The central rule:** a path predicted by static analysis is not a runtime observation. A syscall result is not a kernel-event witness. A remediation preview is not a boot-tested fix.

The tool keeps those boundaries visible instead of collapsing them into a single green check.

---

## Navigate the project

| Goal | Start here |
|---|---|
| Understand the product | [Product overview](https://anshika-lamba.github.io/secpol-audit/) |
| Explore reachable paths and evidence | [Blast-Radius Explorer](https://anshika-lamba.github.io/secpol-audit/blast-explorer.html) |
| Inspect findings, captures and remediation | [Policy Assurance Workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html) |
| Reproduce the resource-manager exercise | [QNX 8.0 codelab](https://anshika-lamba.github.io/secpol-audit/codelab/) |
| Follow the modules and data flow | [Architecture and code map](docs/ARCHITECTURE.md) |
| Inspect results, evidence and caveats | [Submission and evidence notes](docs/SUBMISSION.md) |
| Inspect the latest canonical QNX capture | [Run 48 evidence index](evidence/run_48/README.md) |
| Understand codelab experiment boundaries | [Codelab learner map](codelab/LEARNER_MAP.md) |
| Review codelab execution limits | [Codelab audit baseline](codelab/AUDIT_BASELINE.md) |

## 1. The problem: policy rules compose

QNX security policy is not merely a list of isolated allow/deny statements. A process may be permitted to transition into another security type; that intermediate type may itself be permitted to transition again. Abilities and resource-manager attachment permissions add other ways for a process to reach capabilities that matter.

A rule-by-rule review can miss a transitive path:

~~~mermaid
flowchart LR
    A["ivi_ui_t<br/>compromised entry point"] -->|"settypeid"| B["diag_helper_t<br/>intermediate type"]
    B -->|"settypeid"| C["can_hal_t<br/>higher-impact type"]
    C --> D["Potentially reachable operation"]
    style A fill:#7f1d1d,color:#fff
    style C fill:#7f1d1d,color:#fff
    style D fill:#7f1d1d,color:#fff
~~~

The names illustrate the model; they are not a claim that every deployment uses these exact types.

The engineering question is:

**If a process in type X is compromised, which types and selected operations can it reach through the policy, and what evidence supports each edge?**

Static analysis can identify a path implied by the parsed policy. It cannot establish that a process attempted the transition or that the kernel accepted it. A syscall return value is a stronger observation, but a kernel-event claim additionally needs a matching security event associated with the probe.

## 2. What the tool does

~~~mermaid
flowchart TD
    A["QNX .secpol + .ifs"] --> B["Parse supported constructs"]
    B --> C["Build policy / boot-wiring model"]
    C --> D["Transitive reachability"]
    D --> E["Findings + expected probe schedule"]
    E --> F["QNX 8.0 target probes"]
    F --> G["Structured syscall outcomes"]
    H["libsecpolev event observer"] --> I["Kernel security-event records"]
    G --> J["PID-based correlation"]
    I --> J
    D --> K["Weighted minimum-cut preview"]
    K --> L["Candidate policy + reviewable diff"]
    J --> M["Evidence-aware report"]
    L --> M
~~~

1. **Parse policy and boot inputs.** Read supported QNX .secpol constructs and relevant .ifs wiring into a host-side model.
2. **Model security relationships.** Represent security types, selected abilities, transitions, resource-manager relationships and boot configuration.
3. **Calculate reachability.** Find transitive paths from a starting type and retain the policy relationships behind each edge.
4. **Define probes.** Use an explicit expected-probe schedule so captures can be checked against what they were supposed to exercise.
5. **Exercise the target.** QNX-native programs attempt selected operations and emit structured records with process identifiers, return values and errno.
6. **Observe security events.** A separate sentry consumes QNX 8.0 security events through libsecpolev.
7. **Correlate evidence.** Match probe records and kernel events under the verifier's PID and completeness rules.
8. **Review a repair.** Calculate a weighted minimum-cut candidate, inspect the diff and verify it separately. The tool does not silently apply a production policy.

The host analyzer and target harness are deliberately separate. Host-side analysis does not require QNX to be installed; live target exercises do.

## 3. Read the evidence correctly

| Evidence state | Meaning | Permitted conclusion |
|---|---|---|
| **STATIC_ONLY** | The supported policy model predicts a relationship or path. | The path is implied by parsed inputs; no runtime event is established. |
| **SYSCALL_ONLY_UNOBSERVABLE** | A target probe returned an outcome, but no matching kernel-event witness was correlated. | The syscall result is available; kernel-event correlation is not. |
| **OBSERVED_AND_CORRELATED** | The probe result is matched to a corresponding QNX security event under documented rules. | There is a correlated target observation for that probe. |

Three rules follow:

- **No event is not proof of denial.** Missing, dropped, mismatched or unobservable events remain incomplete or unknown.
- **Completeness is not security.** A complete capture can document a vulnerable policy accurately.
- **Separate experiments stay separate.** Independent per-edge probes are not one parent/child lineage. A static remediation result is not a boot of the generated policy.

The verifier checks declared schedules and capture integrity. Missing or malformed records must not be promoted to a successful complete capture.

### Error outcomes are not interchangeable

For the documented resource-manager attachment exercise:

| Result | Interpretation in this scenario |
|---|---|
| **EACCES (13)** | Policy denial of the requested attachment. |
| **EPERM (1)** | Missing required ability, such as pathspace. |
| **EEXIST (17)** | The pathname is already occupied; collision / inconclusive, not policy denial. |

These interpretations are scenario-specific. Inspect the operation, stage, policy and target output before classifying an errno.

## 4. Demonstrated QNX 8.0 scenario

The committed target evidence described here was produced on **QNX Neutrino 8.0 under QEMU x86_64 TCG**. It is not physical-hardware evidence.

### Two-hop process lineage

The vulnerable M3 sentry capture records this parent/child chain:

~~~text
ivi_ui_t  --settypeid-->  diag_helper_t  --settypeid-->  can_hal_t
PID 16388                 PID 20485                    PID 20486
~~~

The lineage log records both spawns as successful and records HOP2_RESULT=GRANTED for the second-hop operation. The separate M0 sentry capture records the first transition denied with EPERM; the second hop is not reached.

**Inspect the raw records:**
- [M3 two-hop sentry lineage](evidence/qemu_logs/M3_sentry_escalate.log)
- [M0 clean sentry lineage](evidence/qemu_logs/M0_sentry_clean.log)

### Do not conflate lineage and edge-probe captures

The M3 Blast receipts are a separate set of independent per-edge probes. They show selected policy edges being exercised from their own probe processes; they do not establish one process traversing both edges.

The actual parent/child chain is in the sentry lineage log. The independent edge-probe set has its own declared schedule and completeness results. Two independently successful edge probes do not, by themselves, prove a single process followed the composed path.

### Committed capture summary

These are committed QEMU x86_64 TCG results, not physical-hardware measurements:

| Scenario | Expected | Completed | Correlated events | Dropped | Mismatches | Status |
|---|---:|---:|---:|---:|---:|---|
| M3 Blast · vulnerable | 12 | 12 | 12 | 0 | 0 | COMPLETE |
| M0 Blast · hardened | 12 | 12 | 12 | 0 | 0 | COMPLETE |
| ADAS 12-type model · vulnerable | 16 | 16 | 16 | 0 | 0 | COMPLETE |
| ADAS 12-type model · fixed | 16 | 16 | 16 | 0 | 0 | COMPLETE |

The ADAS fixture is a 12-type policy model, not twelve independent production services. COMPLETE means the capture satisfied its declared schedule and correlation contract. It does not mean the policy is secure.

See [Submission and evidence notes](docs/SUBMISSION.md) for the full interpretation and provenance boundaries.

## 5. Remediation: proposal, not automatic policy rewrite

The remediation engine calculates a weighted minimum cut over the modeled privilege graph. It proposes relationships to remove or narrow so that the modeled escalation path is disconnected.

The output is review-first:
- the selected cut is visible;
- the candidate policy is written separately;
- a unified diff exposes the proposed changes;
- static verification can check the resulting graph;
- target compilation and boot validation remain separate gates.

The edge weights are engineering preferences, not measured remediation costs. A minimum cut is not proof that the generated policy preserves every intended behavior.

Reviewers should ask:
1. Does the cut disconnect the modeled path?
2. Which policy declarations changed?
3. Which unrelated relationships were preserved?
4. Does the candidate compile with QNX's secpolcompile?
5. Does the exact compiled candidate boot in the intended image?
6. Does the same attack now fail for the expected reason?

The focused QNX target for the engine-generated M3 candidate is:

~~~bash
make qemu-m3-engine-fixed
~~~

This target is intended to generate the candidate from qnx_demo/mutants/M3_2hop_escalate.secpol, compile that exact generated file, package the compiled policy and verify the corresponding QEMU run. Inspect the fresh output and verifier result; do not substitute a separately hand-authored fixed policy and call it the engine output.

## 6. Try it locally

### Requirements

- Python 3.10 or newer.
- Git.
- Optional: QNX SDP 8.0 and QEMU x86_64 for live target exercises.
- Optional: GCC for host-side C stub / parser checks.

The core Python package uses the standard library. The dev extra installs pytest.

### Clone and install

~~~bash
git clone https://github.com/anshika-lamba/secpol-audit.git
cd secpol-audit
python -m venv .venv
~~~

Activate the environment:

~~~bat
:: Windows Command Prompt (cmd.exe)
.venv\Scripts\activate.bat
~~~

~~~bash
# macOS / Linux
source .venv/bin/activate
~~~

Install development dependencies:

~~~bash
python -m pip install -e ".[dev]"
~~~

### First commands

Check a policy and its IFS wiring:

~~~bash
secpol-audit check examples/adas_12svc.secpol --ifs examples/adas_12svc.ifs
~~~

List transitive privilege paths:

~~~bash
secpol-audit paths examples/adas_12svc.secpol --ifs examples/adas_12svc.ifs
~~~

Run the shipped demonstration:

~~~bash
secpol-audit demo
~~~

Replay committed evidence offline. This does not boot QNX:

~~~bash
make verify-offline
~~~

Run the host test suite:

~~~bash
pytest -q
~~~

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | Command completed; the check reported no policy findings. |
| 1 | Command completed; policy findings were reported. |
| 2 | Command, input parsing or internal execution error. |

An internal error is not a policy finding. Automation should handle exit code 2 separately from a policy violation.

## 7. Run the live QNX 8.0 exercises

The live path requires an installed QNX SDP 8.0 environment, relevant target packages and QEMU x86_64. Source the environment script supplied by your QNX installation before invoking build targets.

Confirm the tools resolve:

~~~bash
qcc -V
secpolcompile
mkifs
qemu-system-x86_64 --version
~~~

### Actual resource-manager codelab target

The codelab includes a dedicated image that launches minimal_resmgr as a persistent service. It checks three outcomes:

1. An allowed security type starts the service and attaches /dev/codelab_allow.
2. A separate client opens that pathname successfully, demonstrating that the service is reachable over IPC.
3. A second type attempts to attach /dev/codelab_deny without allow_attach; the expected result is EACCES (13).

Run:

~~~bash
make qemu-codelab-resmgr
~~~

The verifier requires the allow → client-open → deny sequence. Inspect evidence/qemu_logs/codelab_resmgr.log after the run.

This is distinct from the short-lived qnx_demo/kprobe.c attachment probes and from the secpol_sentry lineage experiment. Follow the [codelab](https://anshika-lamba.github.io/secpol-audit/codelab/) for the complete learner route and experiment boundaries.

### Other QEMU targets

| Make target | Purpose |
|---|---|
| make qemu-codelab-resmgr | Build, boot and verify the persistent resource-manager codelab image. |
| make qemu-m3-engine-fixed | Generate, compile, boot and verify the engine-produced M3 remediation candidate. |
| make qemu-m3-fixed | Build and verify the separately maintained M3 fixed-policy image. |
| make qemu-sentry | Build and boot sentry lineage scenarios. |
| make qemu-blast | Build and run independent blast-probe scenarios. |
| make qemu-adas-blast | Run ADAS 12-type policy-model probe scenarios. |
| make qemu-secpolgen | Capture and extract QNX secpolgenerate output. |

These targets are not interchangeable. Read each recipe and verifier output for the experiment it runs. A successful build is not automatically a successful runtime verification.

## 8. Interfaces

| Interface | Purpose |
|---|---|
| CLI | Repeatable policy checks, path analysis, demos and remediation workflows. |
| Blast-Radius Explorer | Visual inspection of reachability paths and evidence labels. |
| Policy Assurance Workbench | Review findings, captures, remediation and receipts. |
| QNX codelab | Guided exercises from policy input to target-side observation. |
| Web API | Optional local service for workspace-backed inspection. |
| MCP server | Optional read-only interface for coding assistants. |
| Terminal UI | Optional terminal snapshot of project state. |
| VS Code extension | Editor integration source and buildable package. |

Optional interfaces:

~~~bash
# Web API
python -m pip install -e ".[web]"
secpol-audit-web --workspace . --host 127.0.0.1 --port 8765

# MCP server (read-only)
secpol-audit-mcp --workspace .

# Terminal UI
secpol-audit-tui --workspace .
~~~

The web API binds to loopback by default. Do not expose workspace-inspection endpoints publicly without authentication and deployment controls.

## 9. Repository map

~~~text
secpol-audit/
├── secpol_audit/       Host parser, policy model, graph analysis,
│                       checks, remediation, verification and service layer
├── qnx_demo/           QNX-native C probes, sentry, resource-manager demo,
│                       policy variants and IFS templates
├── harness/            QEMU orchestration, capture verification,
│                       manifests and browser generators
├── evidence/           Committed QEMU logs, completeness records,
│                       provenance receipts and checksums
├── examples/           Policy and IFS inputs for analysis
├── tests/              Unit, regression, adversarial, CLI, parser,
│                       browser and evidence-replay tests
├── docs/               Product pages, workbench, explorer and reviewer docs
├── codelab/             Guided learner materials and starter exercises
├── web-dashboard/      Workbench source/template
└── vscode-extension/   VS Code integration
~~~

### Follow the data through the code

~~~mermaid
flowchart LR
    A[".secpol / .ifs"] --> B["secpol_audit parser + IR"]
    B --> C["Reachability / blast analysis"]
    C --> D["Findings + expected probes"]
    D --> E["QNX C probes"]
    E --> F["KPROBE_JSON"]
    G["secpol_sentry + libsecpolev"] --> H["SECPOLEV_JSON"]
    F --> I["Evidence verifier / PID correlation"]
    H --> I
    C --> J["Remediation engine"]
    J --> K["Candidate policy + diff"]
    I --> L["Reports / workbench / explorer"]
    K --> L
~~~

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for module-level responsibilities and generated-file relationships. Generated workbench and explorer outputs have source/generator relationships; update their source and regenerate rather than patching generated HTML alone.

## 10. Verification and CI

The repository separates host checks from QNX target checks.

### Host-side checks

~~~bash
pytest -q
make verify-offline
make verify-fixtures
make verify-evidence
~~~

- The pytest suite runs in CI on Python 3.10 and 3.12.
- Offline replay checks committed evidence against declared expectations; it does not create a fresh QNX observation.
- Fixture verification exercises verifier behavior on synthetic inputs; fixtures are not live target captures.
- Evidence-manifest verification checks recorded files against their manifest.

### QNX-enabled workflow

The QNX-enabled workflow installs or uses QNX SDP 8.0, builds target programs, boots QEMU images, runs declared verifiers and captures target output. See the [QNX workflow](.github/workflows/qemu-sentry.yml) and its run history for actual status.

A passing CI badge means the configured workflow passed. It does not mean every optional target, every architecture or every production policy has been validated.

## 11. Design choices and trust boundaries

**Deterministic, inspectable core.** The core package is Python 3.10+ and uses the standard library. Development dependencies are separate. Analysis and remediation produce inspectable outputs rather than silently mutating a target.

**QNX tools remain authoritative.** The host parser models supported policy and boot-image constructs. It is not a complete replacement for QNX's policy compiler, image builder or kernel. Use secpolcompile, mkifs and a booted target to validate target artifacts.

**Runtime evidence is scoped.** Committed live evidence is QNX Neutrino 8.0 under QEMU x86_64 TCG. QEMU is emulated; its timings are not physical-hardware performance measurements. AArch64 cross-compilation is not AArch64 runtime parity.

**Correlation has assumptions.** PID correlation depends on event fields, probe records, the expected schedule and verifier contract. Unobservable and incomplete states are preserved rather than converted into denials.

**Remediation is review-first.** Minimum-cut weights encode engineering preferences, not empirically measured costs. A generated policy must be reviewed, compiled and tested against the intended workload before deployment.

**No certification or formal-proof claim.** This project does not claim formal verification of all QNX policy semantics, production readiness, ISO 26262 compliance, ASIL-D status or a safety case.

## 12. Current limitations

- **Policy-language coverage:** static analysis supports a documented subset of QNX policy/build inputs. Unsupported or unmodeled constructs can limit static conclusions.
- **Target scope:** committed live evidence is QNX Neutrino 8.0 on QEMU x86_64 TCG, not a physical board.
- **Architecture scope:** AArch64 compile checks do not establish boot/runtime parity.
- **Probe scope:** runtime probes exercise selected operations and declared scenarios, not every syscall or execution path.
- **Event visibility:** no matching event means unobservable or incomplete evidence, not an inferred denial.
- **Remediation quality:** a graph cut can disconnect the modeled path while still requiring human review for intended functionality and policy semantics.
- **Deployment:** this is an engineering aid, not a substitute for target-specific security review or QNX vendor documentation.

## 13. Project status and contribution

The repository contains the analyzer, QNX target harness, evidence verifiers, browser interfaces, optional integrations and a guided codelab. It is an engineering tool under active development; the limitations above are part of its contract.

Useful contribution areas are narrow and testable:
- add a policy-language fixture with an expected parser/model result;
- add an adversarial evidence fixture that must remain incomplete or inconclusive;
- add a target-side probe with an explicit expected schedule and verifier;
- improve the codelab while preserving the distinction between host replay and fresh target evidence;
- document a reproducible QNX 8.0 behavior with exact target, command and output.

For behavior changes, include tests and update evidence/limitations documentation. Do not claim runtime support based only on a host stub or static fixture.

## License

MIT. See [LICENSE](LICENSE).
