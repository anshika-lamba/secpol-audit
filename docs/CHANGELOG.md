# Change log (this iteration)

## Defects fixed (found by the new differential benchmark and conformance table)

| Defect | Effect | Fix | Regression test |
| --- | --- | --- | --- |
| Path enumeration capped at 6 hops with no finding | A chain longer than 6 hops was silently under-reported (recall 0.963 on the benchmark) | Exhaustive reachability pass; `beyond_display_depth` metadata | `test_nine_hop_chain_is_not_silently_truncated` |
| Tier-by-tier min-cut kept a redundant edge on cyclic graphs | 15 of 694 checked cuts were not minimum (up to +25 weight) | Reverse-delete irredundancy pass | `test_min_cut_has_no_redundant_edge` |
| `[+script] file` host-file startup script produced no commands and no diagnostic | All startup-wiring checks silently skipped | Resolve, parse and merge host scripts; refuse when unresolvable | `test_host_file_startup_script_is_analyzed_not_skipped` |
| Unknown or undocumented script modifiers, adjacent modifier groups, `${VAR}` / `$(...)` command names, repeated `on -T` / `-u` were silently accepted or misread | Misclassified or invisible services | Structured `UNSUPPORTED_CONSTRUCT` diagnostics | `tests/test_mkifs_conformance.py` (49 cases) |
| Backslash-newline in an inline script was joined as a continuation | Contradicts the mkifs reference; could make an untyped service look typed | Refused as ambiguous | `CONT-01` |
| Pipes, redirection, `&&`, mid-line `&` accepted without comment | A command after the operator never starts under mkifs | New `IFS_SHELL_SYNTAX_IGNORED` finding | `SH-01` to `SH-06` |
| Unexpected exception exited with status 1 | A crash looked like "findings exist" | `INTERNAL_ERROR`, exit 2 | `test_internal_error_exits_2_not_1` |

## Added

`secpol-audit bench`, `demo`, `equiv`, `trace`, `explain`, `ifs-conformance`; `harness/verify_engine_fix.py` and
`make qemu-m3-engine-fixed` (manual QNX step, not yet run); three read-only MCP tools (`explain_findings`, `compare_policies`,
`analyze_trace`); `docs/BENCHMARK.md`, `docs/ENGINE_FIX_EVIDENCE.md`, `docs/MKIFS_CONFORMANCE.md`.

## Not done, on purpose

* No new QNX capture was produced (no SDK in the authoring environment). The engine-fix boot is prepared, validated against a
  synthetic fixture, and clearly marked **not yet run**.
* No claim of mkifs equivalence; the boundary is measured, not asserted.
* No live Anthropic API call was made; the model path is tested with a fake transport.
