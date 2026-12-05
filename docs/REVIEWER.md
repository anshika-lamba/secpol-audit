# Reviewer workflow

`secpol-audit review` creates a read-only, evidence-grounded review from the
existing deterministic analyzer. It does not introduce a second policy engine.

## Quick start

```bash
secpol-audit review examples/adas_12svc.secpol --ifs examples/adas_12svc.ifs
secpol-audit review examples/adas_12svc.secpol --ifs examples/adas_12svc.ifs --format json
```

The default provider is deterministic and offline. Optional model-assisted
explanations reuse the existing fact-bounded explainer:

```bash
ANTHROPIC_API_KEY=... secpol-audit review examples/adas_12svc.secpol --ifs examples/adas_12svc.ifs --provider anthropic
```

Model explanations are advisory. Every explanation is checked against the
analyzer's finding/path/cut facts and rejected output falls back to a deterministic
template. The model cannot alter findings, severities, the review decision, or
the process exit code.

## Decision semantics

- `NEEDS_REVIEW`: one or more deterministic findings were emitted.
- `PASS`: no findings were emitted by the enabled checks for these inputs.
  This is not a proof of security or a certification.
- Analysis/parser failures exit non-zero and do not produce a PASS report.

The report always marks runtime evidence as `NOT_PROVIDED`. This command does
not boot QNX/QEMU, execute probes, parse a kernel event stream, or infer runtime
proof from static reachability. Use the project's runtime-evidence workflows
separately when making kernel-observation claims.

The command is read-only with respect to policy inputs. Remediation information
is a proposed in-memory result; no source policy is rewritten.
