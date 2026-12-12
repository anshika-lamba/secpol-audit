# Codelab learner map

This page is the orientation layer for the QNX 8.0 codelab. Follow the numbered steps in order, but keep the three experiments distinct.

## Choose your route first

**Both routes run in a local terminal.** Host/offline does not mean browser-only: you run Python commands on your computer, but Route A does not require QNX SDP, a QNX VM, or QEMU.

- **Route A — HOST / OFFLINE:** use Python 3.10+ and the project dependencies. Replay committed evidence, verify the saved resource-manager capture with `python3 harness/verify_codelab_resmgr.py evidence/qemu_logs/codelab_resmgr.log`, run static analysis and remediation previews, and complete the challenge. At live-only steps, inspect the linked historical output and mark fresh target execution **not run**.
- **Route B — LIVE QNX 8.0 QEMU:** use QNX SDP 8.0, a valid license, `qcc`, `secpolcompile`, `mkifs`, and `qemu-system-x86_64`. Run the live resource-manager and generated-policy boot targets. This route produces fresh QEMU observations.

The Route A resource-manager command verifies the recorded `allow → separate client open → deny` sequence in a historical log. It does not boot QNX. The optional host C stub is only a compile smoke test, not a resource-manager runtime test.

## The learning path

```mermaid
flowchart TD
  A[0. Choose route] -->|Route B · Live QNX| B[1. Live resource-manager service]
  A -->|Route A · Host/offline| R[1. Verify committed resource-manager capture]
  B --> C[2. Static multi-hop policy audit]
  R --> C
  C --> D[3. Replay and classify probe outcomes]
  D --> E[4. Replay and inspect libsecpolev evidence]
  E --> F[5. Explain remediation cut and diff]
  F --> G[6. Host preview; live boot only on Route B]
  G --> H[7. Repair independent challenge]
```

## What each experiment is—and is not

| Experiment | Inputs / execution | Valid conclusion | Do not claim |
|---|---|---|---|
| Resource-manager service | Route B: dedicated QNX 8.0 QEMU IFS; Route A: verifier over the committed `evidence/qemu_logs/codelab_resmgr.log` | Route B: live allowed attach, client open, and denied attach in that run. Route A: those events are present in the named historical capture | That Route A performed a fresh boot, or that this is the `kprobe`/`secpol_sentry` two-hop run |
| Static policy audit | Policy and IFS inputs on the host | The declared rules compose into a statically reachable path | That the path was executed by a kernel |
| Probe + event correlation | `kprobe` and `secpol_sentry` harness; fresh or explicitly historical logs | A probe outcome has a matching event under the stated PID rules | That unrelated receipts form one continuous process lineage |
| Generated-policy remediation | `secpol-audit fix` output, compiled bytes, IFS, QEMU boot, verifier | The exact generated policy was booted and the specified attack outcome was observed, when fresh verifier evidence passes | That a hand-authored fixed fixture is the generated output |
| Hands-on challenge | Separate `web_ui_t` challenge fixture and focused grader | The candidate satisfies the grader's declared static invariants | General policy equivalence, QNX compiler acceptance, or runtime proof |

## Evidence vocabulary

- `STATIC_ONLY`: inferred from policy/IFS structure.
- `SYSCALL_ONLY_UNOBSERVABLE`: the probe ran, but no matching kernel event was available.
- `OBSERVED_AND_CORRELATED`: probe and event were matched by PID under the harness rules.
- `HISTORICAL`: a committed capture from an earlier run. Replaying it does not create a new observation.
- `INCOMPLETE`: missing, dropped, mismatched, or unobservable evidence. Absence of an event is not proof of denial.

## Learner checkpoints

1. Before Step 1, predict which type should attach and which should be denied.
2. After Step 2, write down the complete static chain and identify the privileged sink.
3. After Step 3, explain why `EACCES`, `EPERM`, and `EEXIST` are not interchangeable.
4. After Step 4, explain what the PID correlation proves and what dropped events would invalidate.
5. Before Step 6, identify the exact generated policy file that must reach `secpolcompile` and the boot image.
6. In Step 7, explain which legitimate capabilities and IPC behavior your repair preserved.

## Completion standard

You have completed the learning objective only when you can explain the difference between a static path, a syscall result, and a kernel-correlated observation—and can state which of those the specific command actually produced. Clicking “Mark Step Complete” or answering a quiz is progress tracking, not evidence that a command ran.

## Related documents

- [Guided codelab](README.md)
- [Source/evidence audit](AUDIT_BASELINE.md)
- [Generated-policy evidence contract](../docs/ENGINE_FIX_EVIDENCE.md)
