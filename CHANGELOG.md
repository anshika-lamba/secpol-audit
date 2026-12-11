# Changelog

## 1.0.2 — 2026-12-11

### Added
- QNX SDP 8.0 parser support for postfix `unlock` and `noinherit` modifiers.
- Sticky `nonroot` modifier scope across subsequent abilities in the same `allow` statement.
- Explicit representation of negative pseudo-ability exclusions such as `-mem_phys`.
- Static path reporting for both the one-hop helper reach and the transitive two-hop CAN-HAL path.

### Fixed
- Exclude negative ability entries from privilege-sink, firmware, pruning, and remediation-cut classification.
- Preserve negative exclusions and `nonroot` scope when rendering remediation output.
- Distinguish a historical Run 48 replay fixture from the current remediation output; stale target evidence is reported as `NOT YET BOOTED` rather than passed or treated as a demo failure.
- Keep incomplete PID lineage separate from independently verified first-hop evidence.

### Validation
- Full host test suite, Ruff, strict mypy, package-install smoke tests, browser smoke, and VS Code build are enforced by GitHub Actions.
- The QNX 8.0 live workflow compiles the vendor Utilities Reference fixture with `secpolcompile`; the final post-release-candidate QEMU capture is tracked separately from this package changelog.
