# Changelog

## Unreleased (`arena/3ff7979d-secpol-audit`)
- **PR #19**: Target-bound kernel proof (`target_id`, `range` containment, `channel_type` override), operation-specific manifest validation (`qnx_demo/blast_expected_probes.json`), IFS cross-check, and `qnx_demo/kprobe.c` `secpol_get_type_id(NULL, target_type)` fix.
- **PR #1**: Constrained min-cut remediation (`protected_edges`, `edge_costs`, `UnrepairablePolicyError`), fail-closed verification receipts (`secpol_audit/remediate_verify.py`), exhaustive small-graph oracle tests, and release packaging.
