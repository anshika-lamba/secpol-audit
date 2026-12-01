# Codelab comparison: secpol-audit and Blueprint

This is a design comparison, not a ranking or a claim about judging outcomes.
It compares the public tutorial structures available during the hackathon.

| Dimension | secpol-audit tutorial focus | Blueprint tutorial focus |
|---|---|---|
| Main task | QNX 8.0 security-policy analysis, allow_attach, multi-hop settypeid, evidence correlation, and remediation | A broader contract/trace workflow: inspect a report, create a contract, record traces, intentionally break behavior, enforce, and integrate with CI |
| Distinctive technical exercise | Explain a weighted min-cut, preserve review-only IPC, then compile and boot the exact generated repair | Teach learners to capture traces from a target and use contracts to detect behavioral drift |
| Runtime learning | Persistent resource-manager exercise plus a separate kprobe/sentry evidence exercise | Guided end-to-end trace capture and failure/recovery path |
| Challenge style | A second policy graph requires a one-edge repair that preserves useful rules | Guided workflow checkpoints and CI integration |

Blueprint's public tutorial has an advantage in broad onboarding and a strongly
sequenced record → break → inspect → enforce → CI path. secpol-audit should
not try to compete by adding lesson count. Its differentiator is a narrower,
QNX-specific lab: a real secpol_resmgr_attach() service, policy graph
analysis, weighted remediation with a preserved-edge constraint, and
PID-correlated libsecpolev evidence.

The differentiator only holds when live scripts are actually run and fresh
logs are retained. If either QEMU exercise is not run, label it NOT RUN;
do not present historical replay as equivalent.
