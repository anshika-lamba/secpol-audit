# secpol-audit

[![CI](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml)

**A deterministic QNX Neutrino 8.0 security-policy auditor that follows privilege paths from `.secpol` rules to independent syscall results and PID-correlated kernel events.**

The problem is compositional: a policy can look reasonable one rule at a time while its type-transition graph permits a multi-hop path into a more privileged domain. Static analysis can identify that path, but it cannot by itself prove that a transition occurred on a target. A syscall return value is useful, but it is not the same thing as an independently observed kernel event. `secpol-audit` keeps those evidence layers separate and reports where they agree, disagree, or remain unobserved.

## Explore the result

- **[Product overview](https://anshika-lamba.github.io/secpol-audit/)** — the reviewer-facing story: the policy/runtime gap, three evidence layers, a vulnerable-versus-hardened replay, remediation, architecture, and explicit scope limits.
- **[Interactive engineering workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html)** — scenario switcher, attack-path walkthrough, expandable evidence receipts, remediation preview, build diagnostics, IPC analysis, target-capture inventory, and hash-chain status.
- **[Standalone Blast-Radius Explorer](https://anshika-lamba.github.io/secpol-audit/blast-explorer.html)** — origin-relative graph view with a selectable evidence matrix and raw probe/kernel records.
- **[Hands-on QNX 8.0 Codelab](https://anshika-lamba.github.io/secpol-audit/codelab/)** — build, probe, observe, audit, remediate, and verify a resource-manager policy.
- **[Submission narrative](docs/SUBMISSION.md)** — problem, contribution, demonstration, evidence, verification, and limitations.
- **[Design system and accessibility notes](docs/DESIGN_SYSTEM.md)** — product art direction, spatial topology enhancement, responsive behavior, reduced-motion fallback, and frontend verification.
- **[Build parser scope and trust boundaries](docs/BUILD_PARSER_SCOPE.md)** — mkifs include expansion, startup-command classification, workspace confinement, and explicit static-analysis limitations.

## What it does

### 1. Static policy and boot-wiring analysis

The host-side engine parses QNX `.secpol` and `.ifs` inputs, models type transitions, and follows transitive privilege paths. It reports issues such as `settypeid` escalation chains, untyped IFS services, launch ordering before `secpolpush`, undefined security types, and risky `allow_attach` / path-space combinations. Explicit mkifs `[+include]` buildfiles are expanded in order with source-file provenance, including optional files and explicit `search=` / `MKIFS_PATH` lookup; unresolved variables and unsupported include forms fail closed. Findings are deterministic and include source locations where available.

### 2. Independent runtime probes

The QNX-side `kprobe.c` harness exercises selected operations on target, including `settypeid`, `channel_connect`, and fresh-path `secpol_resmgr_attach()` checks. Results are emitted as structured `KPROBE_JSON` records. Errno classification is operation-specific: for example, `ENOENT` on `channel_connect` is treated as inconclusive rather than a policy denial, and path collisions are not misreported as access-control failures.

### 3. Native kernel-event correlation

`secpol_sentry.c` captures QNX 8.0 security events through `libsecpolev`. The host verifier correlates probe and kernel records by PID, and can use the parent/child PID fields in the two-hop lineage records to connect process transitions. A missing witness is not silently upgraded to a denial.

The evidence state is one of three explicit levels:

| State | Meaning |
| --- | --- |
| `STATIC_ONLY` | A path or relationship is predicted from policy; no matching runtime probe is established. |
| `SYSCALL_ONLY_UNOBSERVABLE` | A syscall probe returned a result, but no matching kernel witness was correlated. |
| `OBSERVED_AND_CORRELATED` | The probe result is matched to the corresponding QNX security event by PID. |

### 4. Remediation and adjacent engineering tools

The project also includes a deterministic weighted minimum-cut remediation preview, privilege-expansion diffs, a `.build` / `.ifs` Build Doctor, SARIF 2.1.0 output, firmware and `secpolgenerate` analysis, target inventory parsing, wait-for graph SCC analysis, deterministic capture comparison, a hash-chained build witness, a read-only MCP server, a terminal snapshot, and a VS Code extension source tree. Their verification status is recorded separately; host-tested helpers are not described as QNX-target verified unless they have a corresponding QNX build or capture.

## Demonstrated QNX 8.0 result

The repository includes committed QNX Neutrino 8.0 captures produced under **QEMU x86_64 TCG**. The key demonstration is a modeled two-hop path:

```text
ivi_ui_t  --settypeid-->  diag_helper_t  --settypeid-->  can_hal_t
```

In the separate M3 sentry lineage capture, [`evidence/qemu_logs/M3_sentry_escalate.log`](https://github.com/anshika-lamba/secpol-audit/blob/main/evidence/qemu_logs/M3_sentry_escalate.log), `LINEAGE_HOP1` records parent PID `16388` → child PID `20485`; `LINEAGE_HOP2` records parent PID `20485` → child PID `20486`; and the log records `HOP2_RESULT=GRANTED`. The corresponding M0 sentry capture, [`evidence/qemu_logs/M0_sentry_clean.log`](https://github.com/anshika-lamba/secpol-audit/blob/main/evidence/qemu_logs/M0_sentry_clean.log), records the first transition denied with `EPERM` and `child_pid=-1`.

The two per-edge receipts displayed in the Blast overview come from a different capture, [`evidence/blast/M3_blast_escalate.log`](https://github.com/anshika-lamba/secpol-audit/blob/main/evidence/blast/M3_blast_escalate.log). They are independent probes from PIDs `16388` and `28676`: they show that each edge is permitted when probed separately, but they are not the parent-child lineage evidence. The two capture sets are complementary and must not be conflated.

| Capture | Probes completed | Kernel-correlated | Dropped events | Mismatches | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| M3 Blast, independent edge probes | 12 / 12 | 12 | 0 | 0 | `COMPLETE` |
| M0 Blast, independent edge schedule | 12 / 12 | 12 | 0 | 0 | `COMPLETE` |
| 12-type ADAS policy model, vulnerable | 16 / 16 | 16 | 0 | 0 | `COMPLETE` |
| 12-type ADAS policy model, fixed | 16 / 16 | 16 | 0 | 0 | `COMPLETE` |

The ADAS case is a **12-type policy model**. It should not be read as evidence that twelve independent production services were launched. `COMPLETE` is a strict capture-completeness result: the expected probe schedule, active policy ID, terminal event statistics, syscall records, and kernel correlations must all match. It does not mean the policy is secure; the vulnerable M3 capture is complete precisely while demonstrating the unsafe path.

## Quick start

Requires Python 3.10 or newer. The core host package uses the Python standard library; `pytest` is only needed for development checks.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Static policy and IFS wiring checks
secpol-audit check examples/adas_12svc.secpol --ifs examples/adas_12svc.ifs

# Inspect a transitive privilege path
secpol-audit paths examples/adas_12svc.secpol --ifs examples/adas_12svc.ifs

# One-command tour on shipped files: findings, chain, remediation, oracle check, evidence replay
secpol-audit demo

# Replay the committed QNX 8.0 evidence bundle (no QNX SDP required)
make verify-offline

# Run the host test suite
pytest -q
```

A clean policy check exits `0`; policy findings exit `1`; command or parsing failures, and any internal error, exit `2` (an internal error is never reported as findings). The exact command help is available through `secpol-audit --help`.

## Verification you can run without QNX

These are host-only checks. They test the analyzer, not the target; target behaviour is established only by `evidence/`.

| Command | What it establishes | Limits |
| --- | --- | --- |
| `secpol-audit bench` | Agreement with an independent oracle on 1,100 generated policies: detection precision/recall, remediation soundness, **exhaustively checked** cut optimality, plus parser/CLI fuzzing ([`docs/BENCHMARK.md`](docs/BENCHMARK.md)) | Generated dialect subset; consistency, not agreement with QNX |
| `secpol-audit ifs-conformance` | How the buildfile parser treats 49 documented mkifs constructs: modelled, refused, or flagged, never silently ignored ([`docs/MKIFS_CONFORMANCE.md`](docs/MKIFS_CONFORMANCE.md)) | Expectations come from the QNX 7.1 mkifs reference, not from running mkifs |
| `secpol-audit equiv A.secpol B.secpol` | Whether two policies grant the same modelled permissions, regardless of text | Analyzer-modelled atoms only |
| `secpol-audit trace trace.txt --secpol P --ifs I` | Correlates `traceprinter` text with the static policy: IPC edges, EPERM denials, call timing, connections the policy does not grant | Tested on documented line shapes and synthetic traces; no real-target trace is committed |
| `secpol-audit explain P --ifs I` | Plain-language explanations built only from the analyzer's facts; an optional model (`--provider anthropic`) is validated against those facts and falls back to deterministic text | Advisory; the model path is unit-tested with a fake transport, not against the live API |

**Engine-fix evidence.** The remediation engine's generated policy was booted in QNX 8.0 QEMU TCG run `46839434768` and its serial capture is committed under `evidence/qemu_logs/`. `harness/verify_engine_fix.py` checks policy bytes, static residual paths, expected runtime outcomes, and PID lineage. The QNX workflow now includes the engine-fixed log and generated policy in a SHA-256 receipt, then signs and verifies that receipt with GitHub build provenance; this stronger receipt coverage takes effect on a fresh run of the updated workflow. See [the evidence and provenance notes](docs/ENGINE_FIX_EVIDENCE.md).

## Reproduce the target demonstration

A live rebuild requires QNX SDP 8.0.2+ (`qcc`, `secpolcompile`, `mkifs`, and `libsecpolev` for `secpol_sentry.c`) and `qemu-system-x86_64`, together with a valid QNX development environment. The repository's live workflow is `.github/workflows/qemu-sentry.yml`.

```bash
source ~/qnx800/qnxsdp-env.sh
make qemu-blast

# Analyze the vulnerable M3 capture
secpol-audit blast qnx_demo/mutants/M3_blast_escalate.secpol \
  --ifs qnx_demo/build_blast.ifs.in \
  --log qnx_demo/build/blast/M3_blast_escalate.log \
  --expected-probes-file qnx_demo/blast_expected_probes.json \
  --html /tmp/M3-blast.html
```

For the full guided exercise, use the [codelab](https://anshika-lamba.github.io/secpol-audit/codelab/). The committed logs can be replayed without installing the QNX toolchain; replay checks validate the stored evidence and do not replace a fresh target run.

## Run the local workbench

The interactive workbench is generated from `SecpolPlatformService` and works offline. It is emitted to `web-dashboard/index.html` for local use and `docs/workbench.html` for the published site. The product landing page at `docs/index.html` is maintained separately and is not overwritten by the generator:

```bash
python harness/generate_dashboard.py
# or: make dashboard
```

To serve the dashboard with the read-only FastAPI endpoints, install the optional web dependencies and run:

```bash
pip install -e ".[web]"
secpol-audit-web --workspace . --host 127.0.0.1 --port 8765
```

The API binds to loopback by default. Keep it on a trusted local interface; do not expose a workspace-inspection service publicly without adding authentication and deployment controls.

## Evidence and trust boundaries

- **Target scope:** the live captures in this package are QNX Neutrino 8.0 under QEMU x86_64 TCG. They are not physical-hardware validation.
- **Static versus runtime:** static graph reachability, syscall probe outcomes, and kernel telemetry remain separate fields and separate claims.
- **Completeness versus security:** `COMPLETE` means the capture satisfies its verification contract, not that the policy is safe.
- **Build Doctor:** its PASS status means no blocking diagnostic errors were returned. Heuristic warnings remain visible and this status is not a substitute for running QNX `mkifs` or `secpolcompile`.
- **Target counters:** missing CPU, memory, uptime, thread, or scheduling measurements are represented as unavailable, not as zero.
- **Build witness:** SHA-256 chaining detects later modification, deletion, or reordering relative to the chain. Without an external trust anchor it does not authenticate the capture source or timestamp. Human review is a separate gate.
- **No certification claim:** the project does not establish formal policy correctness, production readiness, or safety certification.

## Repository map

| Path | Purpose |
| --- | --- |
| `secpol_audit/` | Parsers, graph analysis, checks, remediation, evidence verification, service layer, and interfaces |
| `qnx_demo/` | QNX C probes, sentry, test resource managers, IFS templates, and policy variants |
| `evidence/` | Committed QEMU serial captures, completeness records, and SHA-256 manifest |
| `harness/` | QEMU runner, evidence verifier (including `verify_engine_fix.py`), dashboard generator, and manifest tooling |
| `web-dashboard/` | Offline-first product workbench and its source template |
| `docs/` | Product landing page, generated workbench, blast explorer, codelab, architecture, and submission material |
| `tests/` | Host unit, regression, adversarial, CLI, C-parser, and evidence-replay tests |
| `vscode-extension/` | Editor integration source and configuration |

## Verification

This package is checked with `pytest -q`, `make verify-offline`, and the host C parser test. These checks validate host logic and the integrity/consistency of committed captures; they do not create a new target run. Fresh QNX compilation and QEMU boots require the QNX-enabled workflow described above.

## License

MIT. See [`LICENSE`](LICENSE).
