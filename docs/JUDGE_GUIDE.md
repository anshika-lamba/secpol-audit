# Judge guide

This guide maps the hackathon claims to inspectable implementation and QNX evidence. It deliberately separates static analysis, target-side syscall results, and PID-correlated kernel events.

| Judging area | What to inspect | Evidence |
|---|---|---|
| Developer tooling & host tools | Policy parser, reachability analysis, remediation preview, CLI and report surfaces. | `secpol_audit/parser_secpol.py`, `secpol_audit/paths.py`, `secpol_audit/remediate.py`, `secpol_audit/cli.py`; host CI in [GitHub Actions](https://github.com/anshika-lamba/secpol-audit/actions/workflows/ci.yml). |
| QNX-specific technology | QNX-native probes, `libsecpolev` sentry, QNX compiler oracle, QEMU boot and engine-generated remediation verification. | `qnx_demo/kprobe.c`, `qnx_demo/secpol_sentry.c`, `harness/verify_engine_fix.py`; [Run 54](https://github.com/anshika-lamba/secpol-audit/actions/runs/48700070161) and [Run 54 artifact index](../evidence/run_54/ARTIFACT_INDEX.json). |
| Codelab / tutorial | Guided QNX 8.0 resource-manager exercise, starter policy, learner challenge and target-side validation. | [Published codelab](https://anshika-lamba.github.io/secpol-audit/codelab/), `codelab/README.md`, `codelab/starter/`, `tests/test_codelab.py`, `evidence/qemu_logs/codelab_resmgr.log`. |

## What Run 54 proves

Run 54's QNX 8.0 QEMU x86_64 TCG workflow completed successfully. The engine-generated fixed policy passed its dedicated verifier: direct access was denied, the first transition was allowed, and the second transition was denied with `EPERM` from the first-hop child process. The QNX oracle receipt records 10 `secpolcompile` cases and 49 `mkifs` cases, with zero silent disagreements, parser crashes or `mkifs` execution errors.

Run 54 does **not** prove physical-hardware behaviour, AArch64 boot behaviour, or production vehicle control. The ADAS example is a 12-type policy model, not twelve independent production services.

## Evidence vocabulary

- `STATIC_ONLY`: predicted from supported policy/build inputs.
- `SYSCALL_ONLY_UNOBSERVABLE`: a target probe returned, but no matching kernel-event witness was correlated.
- `OBSERVED_AND_CORRELATED`: a target probe and QNX security event were matched under the verifier's PID/completeness rules.

A complete capture is complete only against its declared schedule. It is not a claim that the policy is secure.

## AI-use disclosure

AI coding assistants were used as implementation and review aids during development, including drafting or revising code, tests, and documentation. The project author directed the work, integrated changes, reviewed the resulting diffs, and relied on repository tests and QNX-enabled workflow evidence—not AI-generated assertions—as the basis for the published technical claims.
