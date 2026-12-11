# secpol-audit

**A deterministic, fail-closed analyzer for QNX Neutrino 8.0 security policies.** It identifies multi-hop privilege paths, inspects build/IFS relationships, parses selected runtime probe records, and correlates probe results with QNX security-event evidence when the required target captures are supplied.

[Project repository](https://github.com/anshika-lamba/secpol-audit) · [Architecture](https://github.com/anshika-lamba/secpol-audit/blob/main/docs/ARCHITECTURE.md) · [QNX codelab](https://anshika-lamba.github.io/secpol-audit/codelab/) · [Blast-Radius Explorer](https://anshika-lamba.github.io/secpol-audit/blast-explorer.html) · [Policy Assurance Workbench](https://anshika-lamba.github.io/secpol-audit/workbench.html)

![secpol-audit system architecture](https://raw.githubusercontent.com/anshika-lamba/secpol-audit/main/docs/assets/secpol-audit-architecture.svg)

## Install

Requires Python 3.10 or later. The core package has no mandatory third-party runtime dependencies.

```bash
python -m pip install secpol-audit
secpol-audit --version
secpol-audit --help
```

## Quick Start

The `analyze`, `blast`, `fix`, and `equiv` commands work standalone on local `.secpol` files. `secpol-audit demo --quick` also runs from the installed wheel: it replays the packaged historical Run 48 QNX 8.0 evidence archive and requires no QNX SDK. If the current remediation output differs from the historical booted policy, the demo reports `NOT YET BOOTED` rather than treating old runtime evidence as proof of the new output.


Point the CLI at a QNX `.secpol` file that you already have:

```bash
secpol-audit check ./path/to/policy.secpol --no-secpolcompile
secpol-audit paths ./path/to/policy.secpol --no-secpolcompile
```

These commands perform host-side analysis of the supplied file. `--no-secpolcompile` explicitly skips the QNX compiler invocation; it does not provide compiler validation or runtime proof.

Useful additional entry points:

- `secpol-audit-mcp` — read-only JSON-RPC stdio server for MCP-compatible clients.
- `secpol-audit-tui` — terminal overview of the selected workspace.
- `secpol-audit-web` — optional local web API and workspace console.

## Optional web extra

Install FastAPI and Uvicorn support:

```bash
python -m pip install "secpol-audit[web]"
secpol-audit-web --workspace ./path/to/workspace
```

The web server binds to `127.0.0.1` by default and exposes a read-only workspace API. Do not expose it to an untrusted network without adding appropriate authentication and deployment controls.

## What the PyPI package contains

The wheel installs the Python analyzer, command-line entry points, and packaged fallback dashboard asset. It does **not** bundle QNX SDP 8.0, QEMU, sample policy repositories, or the project's committed evidence archive.

For the complete QNX/QEMU demonstration, offline evidence replay, starter policies, tests, and codelab, use the [source repository](https://github.com/anshika-lamba/secpol-audit). Live QNX steps require a separately installed and configured QNX SDP 8.0 toolchain; installing this Python package does not grant or supply QNX tooling.

## Evidence boundaries

- Static graph analysis predicts relationships from the policy and build inputs supplied to it.
- A syscall probe result alone is not a kernel-event witness.
- `OBSERVED_AND_CORRELATED` is reserved for records correlated under the verifier's PID and completeness rules.
- Missing or dropped telemetry is incomplete evidence, not proof of denial.
- The demonstrated target runtime is QNX Neutrino 8.0 under QEMU x86_64 TCG. This package does not demonstrate physical CAN-bus access or compromise of a production vehicle.

The parser supports a documented subset of QNX policy/build constructs. It does not replace QNX `secpolcompile`, `mkifs`, or target validation.

## License

MIT. See the [license file](https://github.com/anshika-lamba/secpol-audit/blob/main/LICENSE).
