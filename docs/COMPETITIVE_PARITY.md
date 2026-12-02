# Product positioning and comparison boundaries

*Snapshot date: 2026-11-29.* This document records the product category and evidence boundary used when positioning `secpol-audit` for the QNX Global Hackathon. It is not an exhaustive market survey, a ranking, or proof that another submission lacks a particular feature.

## The narrow problem we address

QNX developer tools commonly focus on one of several adjacent jobs: build validation, process inspection, trace analysis, IPC diagnostics, developer-agent connectivity, or evidence packaging. `secpol-audit` is centered on a more specific workflow: model transitive `.secpol` privilege transitions, exercise selected policy-sensitive operations on QNX, correlate those outcomes with `libsecpolev` events by PID, and verify the effect of a policy remediation against a separate capture.

The differentiation is therefore in the **join between policy intent and target evidence**, not in claiming that a dashboard, MCP server, deadlock detector, or hash chain is unique by itself.

## Capability map

| Adjacent tool category | Typical question it helps answer | What this project contributes | Evidence boundary |
| --- | --- | --- | --- |
| Build configuration checks | Is this image recipe structurally plausible? | Build Doctor diagnostics plus cross-checks against `.secpol` types and launch wiring | Host-side static analysis; heuristic warnings are not compiler results |
| Process / target inspection | Which processes and security types appear in a capture? | Target inventory parsing tied to a named capture and its evidence level | Current published inventory is a committed QEMU snapshot; some counters are unavailable |
| Kernel trace and event analysis | What did the target report while running? | PID-correlation between independent syscall probes and QNX security events, joined to a static path | QNX 8.0 QEMU captures; not physical hardware validation |
| IPC wait-for diagnostics | Does a supplied wait-for graph contain a cycle? | SCC-based cycle candidates plus a capture-derived ADAS graph example | Scenario- and input-scoped graph analysis, not a system-wide real-time proof |
| Trace-to-policy correlation | Do the connections a kernel trace shows match what the policy grants? | `secpol-audit trace` compares `traceprinter` text with the static policy and reports denials, unexplained successes and call timing | Parser tested on documented line shapes and synthetic traces; no real-target trace is committed |
| Explanation | Why does this finding matter? | Explanations restricted to analyzer facts; model output is validated and falls back to deterministic text | Advisory; live model path not exercised in tests |
| Agent / MCP integration | Can an assistant query the engineering workspace? | Read-only JSON-RPC tools backed by the same workspace-confined service layer | Host protocol/security tests; no policy writes or arbitrary shell tool is exposed |
| Build provenance | Has an event sequence changed since it was recorded? | Append-only SHA-256 chain and a separate human-review gate | Detects later changes relative to the chain; does not authenticate origin or time on its own |

## Public-project comparisons

The original research notes for this submission contained Devpost links and descriptions for other QNX hackathon entries, including QNX Agent Bridge, QNX Build Doctor, QNX-Aegis, QNX Build Witness, BlinkFlow for QNX, QTraceGuard, KEV Doctor, Timeslice, kevscope, and rtcollector. Those notes mixed several evidence levels: some statements came from public project descriptions, some from demo videos, and some pages or source repositories were inaccessible during the snapshot review.

For that reason, this version does not infer that a competitor lacks a feature just because it was not visible in a short demo or inaccessible at review time. It also avoids presenting a feature checklist as a verified head-to-head benchmark. A fair comparison requires running the available projects against the same `.secpol`, `.ifs`, and QNX capture workload, with a published test protocol.

## Defensible claim for the submission

The defensible claim is that this repository demonstrates an end-to-end, reproducible policy-to-runtime-evidence workflow for QNX Neutrino 8.0 under QEMU x86_64 TCG. The repository contains the parsers, QNX-native probe and event-observer code, PID-correlation verifier, remediation preview, raw evidence logs, completeness manifest, tests, and offline interface needed to inspect that claim.

It does not claim formal verification, complete coverage of every QNX security-policy construct, physical-hardware validation, production certification, or a verified absence of equivalent features in another hackathon submission.
