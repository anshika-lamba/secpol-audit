# Codelab learner map

This page is the orientation layer for the QNX 8.0 codelab. Follow the numbered steps in order, but keep the three experiments distinct.

## The learning path

```mermaid
flowchart TD
  A[0. Preflight] --> B[1. Live resource-manager service]
  B --> C[2. Static multi-hop policy audit]
  C --> D[3. Probe and classify outcomes]
  D --> E[4. Correlate libsecpolev evidence]
  E --> F[5. Explain remediation cut and diff]
  F --> G[6. Compile and boot exact generated policy]
  G --> H[7. Repair independent challenge]
  A -. host-only alternative .-> R[Offline replay of committed evidence]
  R -. does not replace live boot .-> B
```

## What each experiment is—and is not

| Experiment | Inputs / execution | Valid conclusion | Do not claim |
|---|---|---|---|
| Resource-manager service | Dedicated QNX 8.0 QEMU IFS; `minimal_resmgr`; separate client; separate denied service type | A live allowed attach, client open, and denied attach occurred in that run if the verifier passes | That this is the `kprobe`/`secpol_sentry` two-hop run |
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
