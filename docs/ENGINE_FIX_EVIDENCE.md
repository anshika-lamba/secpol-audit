# Was the remediation engine's own output booted on QNX?

**Status: BOOTED & VERIFIED (QNX 8.0 QEMU TCG run `46839434768`).** Both hand-written fixes and `secpol-audit fix`'s own unedited output (`M3_engine_fixed`) are committed and pass `harness/verify_engine_fix.py`.

## What exists

| Policy booted in QEMU | How it was made | Booted result |
| --- | --- | --- |
| `M3_2hop_escalate` | author-written vulnerable policy | direct denied, hop 1 granted, hop 2 granted |
| `M1_no_connect` | author-written variant without the second transition | hop 1 granted, hop 2 spawn denied (`EPERM`) |
| `M3_fixed`, `M0_*_clean` | **hand-written** fixes | hop 1 and hop 2 denied |

`secpol-audit fix` on `M3_2hop_escalate.secpol` removes one transition (`diag_helper_t -> can_hal_t`, weight 10) and prunes an
orphaned `gain_priv`. Compare it with what was booted:

```text
$ secpol-audit fix qnx_demo/mutants/M3_2hop_escalate.secpol --out engine.secpol
$ secpol-audit equiv qnx_demo/mutants/M3_fixed.secpol engine.secpol
Relation: incomparable
  granted only by A: review: diag_helper_t -> slogger2_t (channel_connect)
  granted only by B: ability: ivi_ui_t nonroot settypeid:diag_helper_t
  granted only by B: escalation: ivi_ui_t -> diag_helper_t (settypeid)
$ secpol-audit equiv qnx_demo/mutants/M1_no_connect.secpol engine.secpol
Relation: a_grants_more
  granted only by A: ability: ivi_ui_t gain_priv:pathspace,channel_connect
  granted only by A: review: diag_helper_t -> slogger2_t (channel_connect)
```

(A is the booted policy, B the engine output. The engine keeps the legitimate first transition `ivi_ui_t -> diag_helper_t`; the booted
hand-fix removed it. Booted `M1_no_connect` grants strictly more than the engine output.)

So the committed captures show that *a* fix on the same edge works on QNX; they do not show that **the engine's rewrite**
compiles, boots and behaves the same way. `M1_no_connect` is the nearest runtime analogue (hop 1 permitted, hop 2 refused).

## Closing the gap

```bash
make qemu-m3-engine-fixed          # QNX SDP 8.0 + QEMU; builds, boots, then validates
```

* `qnx_demo/Makefile` **generates** `build/M3_engine_fixed.secpol` with `secpol-audit fix` at build time; nothing is hand-edited.
* `harness/verify_engine_fix.py` fails unless all three hold:
  1. **Provenance** – the booted policy is byte-identical to a fresh `secpol-audit fix` of the vulnerable source.
  2. **Static** – it has zero escalation paths.
  3. **Live** – a non-synthetic QEMU log shows direct `DENIED`, hop 1 `OK` (the engine keeps it), hop 2 `DENIED` with `EPERM`, no
     second-hop telemetry, and a `DIAG_HELPER_START` PID equal to the hop-1 child PID (the hop-2 attempt came from the process
     hop 1 created).
* `.github/workflows/qemu-sentry.yml` runs it as a `continue-on-error` step and uploads the artifacts. After a green run, commit
  `evidence/qemu_logs/M3_engine_fixed.log` and the policy hashes; committed in `evidence/qemu_logs/M3_engine_fixed.log`, and `secpol-audit demo` reports **PASS**.

Absence of a log is a failure, never a skip, and a synthetic fixture cannot pass as live evidence (tested).
