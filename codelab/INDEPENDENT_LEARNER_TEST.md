# Independent learner test protocol

**Status: NOT YET RUN.** This file defines the validation required before describing the codelab as independently tested. Do not fill in results from the author’s own walkthrough.

## Tester

Use one technically capable person who did not author the codelab and has not been coached through the steps. Record their relevant shell/C experience and whether they have QNX SDP 8.0 access. If they do not have QNX, test the host/offline route and mark live-QNX completion as not tested.

## Test procedure

1. Give the tester only the public codelab URL and repository link.
2. Ask them to start at the top and follow the route matching their environment.
3. Do not explain commands or repair their environment during the first attempt. Record every intervention separately.
4. Ask them to predict the result before each positive/negative experiment.
5. Ask them to explain the evidence boundary after the telemetry and remediation steps.
6. Have them complete the separate challenge and explain what functionality they preserved.

## Record these measurements

| Measure | Record |
|---|---|
| Environment | OS, Python version, QNX SDP version if present, QEMU version |
| Completion | Steps completed / total; elapsed time per step |
| Command failures | Exact command, exit code, relevant output |
| Missing prerequisites | Tool or environment variable not documented before failure |
| Confusion | Step and exact point where the tester became unsure |
| Interventions | Every hint, correction, or manual repair supplied |
| Concept check | Can tester distinguish static, syscall-only, correlated, historical, and incomplete evidence? |
| Challenge | Grader result and whether required behavior was preserved |

## Pass criteria

- Tester can choose the correct route without author assistance.
- Every command's environment and evidence class are clear before execution.
- The tester does not mistake historical replay for a fresh QNX run.
- The tester understands that missing/dropped events are incomplete, not denial.
- The live resource-manager allow/client-open/deny verifier passes when QNX is available.
- The generated-policy lesson verifies the exact remediation output rather than a hand-authored substitute.
- The tester completes the challenge and explains the preserved invariants.

## Report template

```text
Tester:
Prior experience:
Environment:
Route tested: HOST/OFFLINE | LIVE QNX 8.0 QEMU
Start/end time:
Steps completed:
Command failures:
Undocumented prerequisites:
Confusing instructions:
Interventions required:
Evidence-boundary explanation: PASS/FAIL
Challenge result:
Live QNX steps not tested (if any):
Overall result: PASS / PARTIAL / FAIL
```

## Interpretation

One successful tester is useful formative evidence, not broad usability validation. Report the exact route and environment tested. If the tester needed hints, say so. If only offline replay was tested, do not claim the QNX boot path was independently reproduced.
