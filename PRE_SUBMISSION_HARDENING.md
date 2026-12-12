# Pre-submission hardening record

## Source and scope

Hardening started from commit `d75a632b0ee49052ce80e0c42b19900043417ce1`. The QNX 8.0 evidence was captured at `a6b4f653b7693f01468e8c2328485a1f505021ea` (GitHub Actions run `46214638026`) and committed at `3073abf788667026773c25880f725e8622ecda94` (CI run `46216640147`). Later passes (v3-v5, below) add host-side product surfaces only; the QNX C sources, evidence logs and verifier core are unchanged.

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
- Six manifest logs were not re-captured at `a6b4f65`: the five legacy mutant logs (`qemu_logs/M0_clean`, `M1_no_connect`, `M2_untyped_server`, `M3_2hop_escalate`, `M3_fixed`) and `secpolgenerate/secpolgen_capture.log`. `qemu-sentry.yml` does not run `make qemu-mutants`, and its secpolgenerate step writes to `qnx_demo/build/`. Their SHA-256 values match the manifest; their capture commit is not recorded (see `retained_logs_not_recaptured` in `evidence/MANIFEST.json`).

This record reports what was tested in this environment. It does not claim a
fresh QNX build, a hardware run, safety certification, or production readiness.

## v3 submission and workbench pass (2026-11-29)

The v3 review added a single submission story and an offline-first browser workbench. The original `258 passed` row above is retained as a historical result from that earlier hardening pass; it is not the final v3 package count.

| Check | Final v3 result |
|---|---:|
| `pytest -q` | **271 passed** |
| `make verify-offline` | **5/5 MATCH** against committed QNX 8.0 QEMU logs |
| `make verify-fixtures` | **5/5 MATCH (fixture)** |
| Host Kprobe parser (`gcc -Wall -Wextra -Werror`) | **Passed** |
| `python -m compileall -q secpol_audit harness tests` | **Passed** |
| Fixed-policy CLI smoke check | **PASS, 0 findings**; external `secpolcompile` skipped (QNX SDP unavailable locally) |
| Local FastAPI smoke checks | **8/8 routes returned HTTP 200** |
| Chromium desktop workbench | **Passed**; scenario switch, evidence expansion/filter, and all seven views exercised; no browser errors |
| Chromium mobile workbench | **Passed**; 390px viewport, no horizontal overflow, navigation drawer opens and routes correctly |
| Published workbench | **Generated offline**; `docs/index.html` and `web-dashboard/index.html` are byte-identical and contain no outbound URL dependencies |

The workbench snapshot is generated by `harness/generate_dashboard.py` from `SecpolPlatformService`; machine-specific workspace prefixes are removed from standalone and embedded diagnostic strings. The generated interface keeps the M3 vulnerable and M0 hardened captures separate, labels the ADAS workload as a 12-type policy model, displays Build Doctor warnings, represents missing target telemetry as unavailable, and leaves the witness human-review state at `NOT_REVIEWED`.

No new QNX compilation or QEMU boot was performed during this local v3 review. The target-side claims remain tied to the committed QNX 8.0 QEMU x86_64 TCG evidence and the QNX-enabled workflow documented above.


## v4 product-story and interface pass (2026-11-29)

The v4 pass separates the reviewer-facing product overview from the generated
engineering workbench. `docs/index.html` now explains the policy/runtime gap,
shows an interactive M3/M0 transition replay with source-linked record fields,
and states the QEMU and assurance boundaries before the reviewer reaches the
full tool. `harness/generate_dashboard.py` now writes the workbench to
`docs/workbench.html` and `web-dashboard/index.html`; it no longer overwrites the
product landing page. The workbench receives a refreshed light engineering
canvas, dark navigation rail, clearer evidence tables, and a return path to the
product overview.

## v5 product-story and judge-experience pass (2026-11-29)

The public GitHub Pages entry point is now a product narrative rather than opening directly into a dense engineering console. It leads with the risk and the observable claim, demonstrates the vulnerable and remediated scenarios with committed evidence, distinguishes static reachability from syscall and PID-correlated kernel observations, and makes the reviewer open raw receipts before trusting the summary. The seven-view engineering workbench remains available as a dedicated route. The workbench was refreshed for clearer contrast and remains offline-first.

Current public routes:

- `docs/index.html`: product overview and interactive M3/M0 evidence story.
- `docs/workbench.html`: generated seven-view engineering workbench.
- `docs/blast-explorer.html`: standalone blast-radius explorer.

The v5 checks include the full host regression suite, committed QNX evidence replay, synthetic fixture replay, host C parser test, and desktop/mobile browser interaction checks. These validate the package and UI behavior; they do not substitute for a fresh QNX-enabled build/boot or a public demo video.


## v6 reviewer comprehension and evidence-navigation pass (2026-12-04)

This pass improves how a first-time reviewer moves from the product claim to
the underlying policy and runtime evidence. It changes presentation and
documentation; it does not change the QNX probe implementation, policy
semantics, or the evidence-verification trust model.

- PR #108 added a reviewer-first README, a codebase/architecture map, and a
  concrete two-hop walkthrough. The Workbench's deterministic findings panel
  links findings to relevant policy locations and remediation context; it is
  not an autonomous or generative reviewer.
- PR #109 replaced the concentric blast-radius visualization with a
  left-to-right hop map: compromised origin, successive reachability hops, and
  sinks. Escalation and review-only edges are visually distinct, with selected
  evidence and nodes highlighted. The map presents the existing analysis
  model; it is not a live kernel-discovered graph.
- PR #110 connected Workbench findings to the corresponding blast-analysis
  path model and capture receipts. Scenario-level receipt counts are contextual
  and are not proof that a particular finding executed.

### Verification record

- PR #108 checks passed, including Python 3.10/3.12, browser smoke, VS Code
  extension build, and Ubuntu/macOS/Windows package-install smoke.
- PR #109 checks passed; main CI and GitHub Pages deployment succeeded.
- PR #110 was merged after its required checks passed.
- Main-branch CI after PR #110 merge (GitHub Actions run
  `47315253391`) completed with all seven jobs successful: Python 3.10,
  Python 3.12, browser smoke, VS Code extension build, and package-install
  smoke on Ubuntu, Windows, and macOS.

No new QNX compilation, QEMU boot, or target-side evidence capture was performed
as part of this v6 presentation pass. Existing target-side claims remain
bounded by the QNX 8.0 QEMU x86_64 TCG evidence and its recorded provenance.
The public demo video and a clean-clone codelab rehearsal remain separate
submission-readiness tasks.


## v7 security-model and repository-hygiene pass

Status reviewed against `main` on 2026-12-11. This record distinguishes merged fixes, implementation already present, and verification still outstanding.

### Completed

- [x] **PR #146 merged.** The path-analysis false-negative fixes for broad attach globs, empty-argument `gain_priv`/`channel_connect`, setgid/privilege abilities, and configurable CAN-control demo sinks are on `main`. Merge commit: `587a73de88efde34dc2b2f0c35b31a9d0d920095`.

### Completed in the 2026-12-12 verification pass

- [x] **Minimum-cut termination regression:** added a mutually escalating privilege-cycle test. It verifies that the deterministic sink-tier fallback cuts both required edges and that the remediated policy has zero residual escalation paths.
- [x] **Iterative expanded-transition preservation:** added a staged remediation regression that forces a residual-chain pass, then verifies that cutting one expanded `derive_type` pair preserves the unrelated concrete source/target pairs.
- [x] **Full CI after the regression tests:** GitHub Actions CI [run 604](https://github.com/anshika-lamba/secpol-audit/actions/runs/48925444911) passed on Python 3.10 and 3.12 (**656 tests passed on each**), plus browser smoke, VS Code extension build, and Ubuntu/macOS/Windows package-install checks.
- [x] **Codelab external-link assertion:** replaced the brittle whole-document `https://` substring assertion with parsing of actual HTML `href`, `src`, and `action` attributes. The repaired full CI [run 603](https://github.com/anshika-lamba/secpol-audit/actions/runs/48925289723) passed, and Pages deployment [186](https://github.com/anshika-lamba/secpol-audit/actions/runs/48925288521) succeeded.

### Remaining

- [ ] Audit every current branch against `main`, open-PR heads, tags/releases, and unique commits. The previous live branch listing returned 100 entries on page 1 and 67 on page 2 (167 total at that review); re-count before acting. Do not bulk-delete by age or naming pattern. Preserve any branch with unmerged unique work.
- [ ] After the audit, delete only branches proven merged or abandoned, then document a branch-retention rule.

Branch hygiene is repository maintenance, not a code-quality substitute. A branch is deletable only after its commits are verified reachable from `main` or intentionally archived elsewhere. The remaining branch checkboxes are actual repository-maintenance work; no claim is made that branches were deleted or that the audit is complete.
