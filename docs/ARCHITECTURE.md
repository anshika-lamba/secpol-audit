# Architecture and verification boundaries

`secpol-audit` is organized around one shared host-side service layer. The CLI, read-only MCP server, local FastAPI endpoints, terminal snapshot, and generated browser workbench call the same `SecpolPlatformService`; they do not each implement their own policy semantics.

## Data flow

```text
.secpol + .ifs + expected-probe manifest
                  │
                  ▼
        parsers and policy model
                  │
          static reachability
                  │
                  ▼
  QNX-side independent syscall probes ── KPROBE_JSON
                  │
                  ├───────────────┐
                  ▼               │
    libsecpolev event observer    │
          SECPOLEV_JSON           │
                  │               │
                  └──── PID correlation
                           │
                           ▼
             completeness + evidence states
                           │
              JSON / SARIF / HTML / SVG
                           │
             CLI · MCP · API · workbench
```

The diagram describes the verification flow. It does not imply that every analysis module runs in the QNX kernel: parsing, graph construction, joining, remediation calculation, and report generation run on the host; the probe and event-observer programs are the QNX-native portion.

## Component map

| Layer | Implementation | Responsibility | Verification status in this package |
| --- | --- | --- | --- |
| Shared service | `secpol_audit/service.py` | Workspace confinement, path validation, redaction, common operations | Host unit and integration tests |
| Policy model | `parser_secpol.py`, `parser_ifs.py`, `ir.py`, `paths.py` | Parse supported policy/build constructs and model type relationships | Host tests; exercised by committed QNX cases |
| Static checks | `checks.py`, `diff.py`, `firmware.py`, `prune.py` | Boot wiring, privilege expansion, firmware hardening, and generated-policy review | Host unit/regression tests |
| Runtime evidence | `blast.py`, `events.py`, `runtime.py`, `sarif.py` | Parse probe and event records, classify outcomes, correlate PIDs, enforce completeness | Host tests plus committed QNX 8.0 QEMU captures |
| Remediation | `remediate.py` | Deterministic weighted minimum-cut preview and post-rewrite static verification | Host tests, including an exhaustive small-graph oracle |
| Verification harness | `bench.py`, `mkifs_conformance.py`, `equiv.py`, `harness/verify_engine_fix.py` | Differential oracle benchmark and fuzz, documented-construct conformance table, analysis-level policy equivalence, engine-output provenance check | Host tests; none of these runs QNX |
| Trace correlation | `trace.py` | `traceprinter` text to IPC edges, EPERM denials and timing, compared with the static policy | Documented line shapes and synthetic traces only |
| Explanation | `explain.py` | Fact-grounded explanations; model output validated against analyzer facts, deterministic fallback | Fake-transport tests; live API not exercised |
| Build Doctor | `secpol_audit/build_doctor/` | Structured `.build` / `.ifs` diagnostics and policy cross-checks | Host tests; warnings remain heuristic where documented |
| Target and IPC | `target/`, `ipc/`, `perf/` | Target inventory profiles, wait-for SCC analysis, and timing helpers | Host tests; capture-derived input where present; not all native target paths are QNX-compiled |
| QNX-native programs | `qnx_demo/secpol_sentry.c`, `kprobe.c`, `secpol_inspector.c`, `ipc_demo.c` | `libsecpolev` observer, syscall probes, inspector and IPC examples | `secpol_sentry` and `kprobe` have QNX 8.0 QEMU evidence; inspector and IPC examples have host `gcc -Werror` checks, with target `qcc` status tracked separately |
| MCP server | `secpol_audit/mcp_server/` | Read-only JSON-RPC 2.0 stdio tools, resources, and prompts | Host subprocess protocol and security tests |
| API and browser UI | `api_server.py`, `web-dashboard/`, `docs/index.html` | Loopback API, offline-first dashboard, scenario and evidence inspection | Host tests and Chromium interaction checks at desktop and mobile widths |
| Other developer surfaces | `tui/`, `vscode-extension/`, `docs/codelab/` | Terminal snapshot, editor integration, and guided reproduction | TUI host-tested; VS Code source present, packaging requires Node dependencies; codelab steps are documented against the checked-in fixtures |
| Evidence packaging | `harness/`, `evidence/` | QEMU runner, manifest generation, offline replay, dashboard generation | Host replay and manifest consistency checks; actual target runs belong to QNX-enabled workflow |

## Evidence states

The product reports three non-interchangeable states:

1. `STATIC_ONLY`: an edge or path is present in the parsed policy model. It has not been established by a matching target probe.
2. `SYSCALL_ONLY_UNOBSERVABLE`: a syscall probe has a classified result, but a matching kernel event could not be correlated.
3. `OBSERVED_AND_CORRELATED`: the probe outcome is joined to a QNX security event by PID; lineage records can additionally relate parent and child PIDs.

An absent event, incomplete trace, missing pathname, path collision, or setup failure is not converted into a policy denial. The operation-specific classifiers preserve inconclusive and setup-error states.

## Completeness contract

`COMPLETE` is deliberately stricter than “the log parsed.” The verifier requires a non-empty expected-probe manifest, exact agreement between the IFS probe schedule and that manifest, valid unique probe records, the active nonzero QNX policy ID, a terminal completion marker and final statistics record, consistency between parsed event verdicts and terminal counters, and the required PID correlations. Duplicate, malformed, missing, or out-of-order records fail closed. Synthetic unit-test fixtures cannot be promoted to a real QNX capture.

Completeness answers: *did this capture satisfy its declared evidence contract?* It does not answer: *is this policy secure?* The vulnerable M3 capture is `COMPLETE` because the test was fully observed, even though it demonstrates a permitted escalation path.

## Remediation contract

The weighted min-cut engine computes a candidate policy change and verifies the rewritten policy with the static graph model. The normal preview path does not mutate the input file. Applying a change requires an explicit CLI output path. Target-side confirmation is a separate boot and capture; the M0 evidence is shown independently of the in-memory remediation preview.

## Browser workbench

`harness/generate_dashboard.py` obtains data from `SecpolPlatformService`, relativizes workspace paths, and writes identical standalone pages to `web-dashboard/index.html` and `docs/index.html`. The template is self-contained: no remote JavaScript, fonts, CDN, charting package, or image dependency is required. When served through `secpol-audit-web`, the page attempts to hydrate its views from the loopback API; if that API is absent, the embedded verified snapshot remains usable.

The workbench includes explicit labels for the selected capture, evidence state, unmeasured target fields, heuristic Build Doctor warnings, and the build-witness review gate. The interface does not treat `NOT_REVIEWED` as approval and does not represent null telemetry as zero.

## Known boundaries

- Live QNX evidence in this repository is from QEMU x86_64 TCG, not physical hardware.
- The parser handles the documented subset of `.secpol` and `.ifs` constructs; it is not a formal semantics for all possible QNX policies.
- The 12-type ADAS workload is a policy model, not a claim of twelve independent production services.
- The target inventory contains unavailable fields when the source capture did not report them.
- SHA-256 hash chaining detects changes relative to a chain but does not authenticate its original producer or wall-clock time without an external trust anchor.
- Host tests of a C program or parser do not establish that the binary was built or executed on QNX. QNX-target claims are reserved for components with corresponding QNX build/capture evidence.
