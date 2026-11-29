# Pre-submission hardening record

## Source and scope

This package starts from the uploaded repository snapshot at commit
`d75a632b0ee49052ce80e0c42b19900043417ce1` and incorporates the verified
follow-up fixes from repository commit
`a6b4f653b7693f01468e8c2328485a1f505021ea` (including QNX `posix_spawn`
`EPERM` classification and shell-safe CI assertions), plus the evidence refresh
from main commit `3073abf788667026773c25880f725e8622ecda94`.

The work is a focused trust-and-correctness pass. It does not redesign the
QNX architecture or add unrelated product features.

## Changes made

### Evidence completeness and parser integrity

- `COMPLETE` now requires an explicit, non-empty expected-probe manifest and a
  supplied IFS schedule that matches it exactly. Duplicate scheduled or
  manifest tuples are rejected.
- Synthetic-fixture captures cannot receive `COMPLETE`.
- `COMPLETE` requires exactly one positive kernel policy ID. Duplicate,
  malformed, embedded, or missing ID markers fail closed. When an expected
  policy ID is supplied, it must match.
- A terminal `SECPOL_AUDIT_DONE` marker and exactly one terminal stats record
  are required. Stats must be the final telemetry record, and their OK/DENIED
  split must match the parsed kernel events—not merely their combined count.
- Telemetry record prefixes must begin their own line; embedded telemetry
  markers are rejected. Unknown Kprobe stages are rejected.
- `allow_attach` probes require path metadata that exactly matches the target;
  wildcard path expectations are rejected.

### Probe classification and QNX C handling

- `channel_connect` `ENOENT` is `INCONCLUSIVE`, not a policy denial; unexpected
  `EEXIST` is also inconclusive. Other unexpected errors remain setup failures.
- The emitted stage distinguishes settypeid policy results from failures in
  `posix_spawnattr_init`, `posix_spawn`, and resource-manager setup.
- `posix_spawnattr_init` and `pthread_create` use their direct return codes;
  child `waitpid` outcomes are checked; `secpolev_shutdown` failures are no
  longer silently marked complete.
- Malformed connect specifications and empty CSV probe elements are rejected.

### Documentation and checked-in evidence

- The ADAS workflow description now says “12-type policy model”, rather than
  implying twelve independent production services were launched.
- The codelab uses the fresh QEMU blast log for its complete-evidence walkthrough
  and contains an executable fixed-policy rebuild sequence.
- All committed QNX 8.0 QEMU logs (`evidence/qemu_logs/`, `evidence/blast/`,
  `evidence/adas_blast/`, `evidence/secpolgenerate/`) were freshly captured
  from commit `a6b4f653b7693f01468e8c2328485a1f505021ea` and re-verified as
  `COMPLETE` (12/12 M0 & M3, 16/16 ADAS vulnerable & fixed) with live
  `SECPOLEV_POLICY_ID` markers.

## Verification performed in this environment

| Check | Result |
|---|---:|
| `python -m pytest -q` | **258 passed** |
| Host Kprobe parser compile (`gcc -Wall -Wextra -Werror`) | **Passed** |
| `harness/verify_offline.py` against committed QEMU logs | **5/5 MATCH** |
| `harness/verify_offline.py --fixtures` | **5/5 MATCH** |
| Python bytecode compilation (`compileall`) | **Passed** |
| CLI fixed-policy check | **PASS, 0 findings** |
| Real M0 `verify-events` replay | **PASS, 0 findings** |
| Fresh M0 + M3 QNX blast evidence | **2/2 COMPLETE (12/12 correlated each)** |
| Fresh ADAS vulnerable + fixed evidence | **2/2 COMPLETE (16/16 correlated each)** |
| Evidence manifest log SHA-256 | **12/12 matched** |
| Mutant policy SHA-256 | **10/10 matched** |

The current local runtime is Python 3.13. In addition, GitHub Actions CI run
`46216640147` passed on both Python 3.10 and 3.12 at main commit
`3073abf788667026773c25880f725e8622ecda94`. The QNX live workflow run
`46214638026` passed at evidence source commit `a6b4f653b7693f01468e8c2328485a1f505021ea`,
including QNX SDP 8.0 installation, QNX `qcc` build, QEMU TCG boots for the
sentry, 12-probe blast, 16-probe ADAS, and `secpolgenerate` capture.

## Explicit limitations

- QNX SDP 8.0 tools (`qcc`, `secpolcompile`, `mkifs`) and `qemu-system-x86_64` are
  not installed in this local container. The fresh QNX build and boots were
  performed by the successful GitHub Actions QNX run cited above, not locally
  reproduced in this container.
- The fresh QNX 8.0 captures are QEMU x86_64 TCG runs, not physical hardware.
- The supplemental evidence archive did not contain five unchanged QEMU logs
  listed in its manifest. Those five were retained from the repository ZIP and
  independently matched against the refreshed manifest hashes; all 12 listed
  log hashes and all 10 policy hashes match the final package.
- SHA-256 values in the evidence manifest detect file drift relative to the
  manifest; they do not cryptographically authenticate capture origin or time.

This record reports what was tested in this environment. It does not claim a
fresh QNX build, a hardware run, safety certification, or production readiness.
