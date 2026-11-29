# secpol-audit Platform Architecture

All user-facing surfaces share a single workspace-confined service layer (`secpol_audit/service.py`) so CLI, MCP, VS Code, Web Dashboard, and TUI produce identical deterministic results.

## Layer Map

| Layer | Package / Path | Responsibility | Verification Status |
| :--- | :--- | :--- | :--- |
| **Shared Service** | `secpol_audit/service.py` | Workspace confinement (`resolve_safe_path`), secret redaction, unified operations | Host-tested |
| **Security Engine** | `secpol_audit/parser_secpol.py`, `parser_ifs.py`, `paths.py`, `checks.py`, `blast.py`, `remediate.py` | Multi-hop escalation graphs, weighted min-cut with mathematically safe protected-edge bound (`sum(finite) + 1`), fail-closed `COMPLETE` verification | **Live QNX 8.0 QEMU-verified** (`a6b4f653`) + exhaustive min-cut oracle tested |
| **Build Doctor** | `secpol_audit/build_doctor/` | Structured `.build`/`.ifs` validator (`BD-001`..`BD-014`), `.secpol` cross-check, SARIF 2.1.0, diff-only quick fixes | Host-tested |
| **Build Witness & Provenance** | `secpol_audit/provenance/` | Append-only SHA-256 hash-chained events, tamper/reorder detection, human review gate (blocks AI self-approval) | Host-tested |
| **Deterministic Replay** | `secpol_audit/replay/` | Cross-target capture comparison (`BIT_IDENTICAL`..`DIFFERENT`/`INCONCLUSIVE`), monotonic clock offset & uncertainty | Host-tested |
| **Target, IPC & Perf** | `secpol_audit/target/`, `ipc/`, `perf/` | Named target profiles (`local-mock`, `qemu-x86_64`, `qemu-arm64`, SSH/serial), Tarjan SCC wait-for deadlock detector, `ClockCycles()` percentile analyzer | Host-tested |
| **Native QNX 8.0 C** | `qnx_demo/secpol_sentry.c`, `kprobe.c`, `secpol_inspector.c`, `ipc_demo.c` | `libsecpolev` telemetry, `secpol_resmgr_attach()`, `secpol_get_policy_id()`, `/dev/secpol_inspector`, `MsgSend`/`ClockCycles` demo | `secpol_sentry` & `kprobe`: **QNX 8.0 QEMU-verified**; `secpol_inspector` & `ipc_demo`: host `gcc -Werror` tested, QNX target `qcc` compile pending next workflow run |
| **MCP Server** | `secpol_audit/mcp_server/` | Zero-dependency JSON-RPC 2.0 `stdio` MCP server (10 read-only tools, 3 resources, 5 prompts) | Host subprocess E2E protocol tested |
| **VS Code Extension** | `vscode-extension/` | TypeScript diagnostics, Build Doctor, remediation preview, MCP config/validation | Source complete; `tsc`/`vsce` packaging requires Node devDependencies on networked host |
| **Dashboard, TUI & Codelab** | `web-dashboard/`, `secpol_audit/tui/`, `docs/codelab/` | Systems-engineering Web Dashboard, Terminal UI, interactive multi-step Codelab | Headless Chromium visual QA verified (1440/1024/768/390px) |
