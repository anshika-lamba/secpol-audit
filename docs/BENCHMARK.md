# Differential benchmark: is the analyzer itself correct?

`secpol-audit bench` (also `make bench`) answers one question that no QNX capture can: **does the analyzer agree with an
independent implementation of the same semantics on thousands of policies nobody wrote by hand?** It runs on the host,
needs no QNX SDK, and is seeded, so every number below is reproducible.

```bash
python -m secpol_audit bench --seed 1 --cases 1000 --fuzz-rounds 3000 --cli-rounds 300
```

## How it works

1. A seeded generator builds a ground-truth model (types, privilege tokens, `settypeid` / `derive_type` /
   `default_spawn_type` edges, attribute-mediated edges, `channel connect` edges) and renders it as `.secpol` text.
   A second mode generates long `settypeid` chains (up to 12 hops) to exceed the analyzer's display depth of 6.
2. The **oracle** works on the model, never on `secpol_audit` code: plain graph reachability for escalating pairs, an
   exhaustive minimum-weight edge cut, and a regex reader that re-reads the *rewritten* policy text so remediation is
   re-checked without trusting `parser_secpol`. It shares only the published edge-cost table
   (`remediate.EDGE_KIND_WEIGHTS`), not the solver.
3. Checked per policy: pair-level precision/recall, remediation soundness, optimality of the cut, collateral removal of
   edges outside the cut, preservation of unrelated rules, determinism, and global-mode coverage.
4. A mutation fuzzer feeds corrupted `.secpol` and `.build` text to the parsers/analyzers and corrupted files to the real CLI
   entry point. Anything that is neither a clean result nor a structured `ParseDiagnostic` is counted as *unhandled*.

## Result (seed 1; reproduced by `evidence/bench/bench_report.json`)

| Measure | Original code | Current code |
| --- | ---: | ---: |
| Escalating pairs in the oracle (1000 random + 100 deep-chain policies) | 4349 | 4349 |
| Detection precision | 1.0000 | 1.0000 |
| Detection recall | **0.9632** (160 missed pairs) | **1.0000** |
| Remediation sound after rewrite | 803 / 803 | 803 / 803 |
| Unrelated rules preserved / collateral removals | 803 / 803, 0 | 803 / 803, 0 |
| Minimum cut optimal (exhaustive check, ≤14 pair-edges) | **679 / 694** (15 suboptimal, up to +25 weight) | **694 / 694** |
| Non-deterministic outputs | 0 | 0 |
| Unhandled crashes: `.secpol` / `.build` / CLI fuzz | 0 / 0 / 0 | 0 / 0 / 0 |
| Verdict | FAIL | PASS |

## What it found

* **Silent depth truncation.** Path enumeration was capped at 6 hops and anything deeper was dropped without a finding: in a
  9-hop chain the three earliest types could reach the privileged sink and were reported as safe. Detection is now
  exhaustive (a reachability pass adds the shortest chain for any reachable, privilege-gaining sink); findings carry
  `beyond_display_depth` when a chain is longer than the display bound.
* **Redundant extra cut edge.** On graphs with cycles the tier-by-tier flow occasionally kept one unnecessary edge
  (about 2% of random policies), so the "minimum" cut was not always minimum. A reverse-delete pass now removes any edge whose
  restoration does not reopen an escalating pair; the exhaustive check confirms optimality on every checked case.
* **Crash handling.** An unexpected exception used to exit with Python's default status 1, which is indistinguishable from
  "findings exist". The CLI now exits 2 with `INTERNAL_ERROR` (set `SECPOL_AUDIT_DEBUG=1` for the traceback). The fuzz found no
  such crash today; this makes a future one fail closed.

The tests prove the harness can fail: `tests/test_bench.py` replaces the tool with a truncating analyzer, a no-op remediation
and a rule-deleting remediation and asserts the benchmark flags each.

## What it does not show

* Generated policies use the documented dialect subset; real policies can use constructs the generator never emits.
* Agreement with an independent re-implementation is evidence of internal consistency, **not** of agreement with QNX.
  Target behaviour is established only by `evidence/` captures.
* Optimality is checked exhaustively only for policies with at most 14 distinct escalation pair-edges (694 of 803 here).
* Fuzzing finds crashes, not wrong answers on malformed input that happens to parse.
