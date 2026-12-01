# From QNX 8.0 policy to a running, verified resource manager

**Time:** 45–70 minutes

**Outcome:** Launch a persistent resource manager under a QNX security type,
observe an authorized and a policy-denied call to secpol_resmgr_attach(),
inspect a two-hop settypeid escalation, generate a weighted minimum-cut
repair, compile the exact generated policy with secpolcompile, build an IFS
with mkifs, boot it in QEMU, and verify that the same attack is blocked with
correlated kernel evidence.

> **Evidence rule:** Replaying a committed QNX log is not a fresh QNX run.
> Host-only checks, historical replay, and live QNX QEMU execution are labelled
> separately. The committed fixed.secpol fixture is not proof that automated
> min-cut output was compiled or booted.

## Choose an execution path

| Path | Needs | What it proves |
|---|---|---|
| Host-only | Python 3.10+, pip, GCC | Parser, static analysis, challenge logic, unit tests |
| Offline replay | Host-only plus committed evidence | Replays historical serial logs; no QNX kernel executes |
| Live QNX 8.0 | QNX SDP 8.0 (qcc, secpolcompile, mkifs) and QEMU x86_64 | Fresh build, QEMU boot, syscall and kernel telemetry |

## Step 0 — Clean-machine setup and preflight

**Learning objective:** Install the host analyzer and identify which checks
belong to the host path versus the live QNX path.

**Prerequisites:** Git, Python 3.10 or newer, and pip. Install QNX SDP 8.0 and
QEMU x86_64 separately for the live path.

**Command — clone and install:**

~~~bash
git clone https://github.com/anshika-lamba/secpol-audit.git
cd secpol-audit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
python --version
secpol-audit --help
~~~

**Command — host and replay checks:**

~~~bash
pytest -q
python3 harness/verify_offline.py
~~~

**Command — live-QNX tool check:**

~~~bash
source "$HOME/qnx800/qnxsdp-env.sh"
command -v qcc secpolcompile mkifs qemu-system-x86_64
~~~

**Expected output:** Host install exposes secpol-audit; tests pass; offline
replay reports matches for committed reference logs. The live check prints
paths for all four tools.

**Explanation:** verify_offline.py reads committed serial logs under
evidence/qemu_logs/. Its agreement proves the replay and parser contract, not
that this machine booted QNX.

**Common failure and diagnosis:** If secpol-audit is missing, activate .venv
and rerun pip install. If qcc, secpolcompile, or mkifs is missing, the QNX
environment was not sourced or the SDK is not installed. If QEMU is missing,
install the x86_64 system emulator package for the host.

**Evidence class:** HOST_ONLY for pytest and installation; HISTORICAL_REPLAY
for committed QEMU logs. The tool check alone is not runtime evidence.

**Knowledge check:** Which command performs a fresh QNX boot: verify_offline.py
or harness/run_qemu.sh with an IFS image? The latter.

## Step 1 — Build and boot the real resource-manager exercise

**Learning objective:** Distinguish a persistent resource manager from an
isolated syscall probe, and observe secpol_resmgr_attach() enforcement.

**Prerequisites:** QNX SDP 8.0, QEMU x86_64, and the host package. The GCC
fallback is only a host build smoke test; it does not exercise QNX APIs.

**Command — live exercise:**

~~~bash
bash codelab/run_resource_manager.sh
~~~

The script compiles minimal_resmgr.c with QNX qcc, compiles the dedicated
resource_manager.secpol, builds the IFS with mkifs, boots QEMU through
harness/run_qemu.sh, and checks the new serial capture.

**Expected output:** The fresh capture contains an allowed attach, a persistent
service-ready marker, a denied attach with errno=13, and the QNX completion
marker. The script ends with RESOURCE_MANAGER_QEMU: PASS. PIDs and resource
manager IDs vary by boot.

~~~text
ATTACH=ALLOW path=/dev/codelab_resmgr_allowed ...
RESOURCE_MANAGER=READY path=/dev/codelab_resmgr_allowed ...
ATTACH=DENIED path=/dev/codelab_resmgr_denied ... errno=13 ...
=== SECPOL_AUDIT_DONE ===
RESOURCE_MANAGER_QEMU: PASS
~~~

**Explanation:** Both domains have pathspace. Only codelab_allowed_t has
allow_attach for its exact path. The allowed process remains in dispatch_block()
with the path registered; the denied process reports EACCES. This executable
is distinct from qnx_demo/kprobe.c.

**Common failure and diagnosis:** Missing tools means the SDK environment is
not active. ENOENT or a missing completion marker means the image did not
finish its startup script. EEXIST means the pathname was already occupied and
is not a policy denial. Inspect codelab/build/resource_manager.log.

**Evidence class:** FRESH_QNX_QEMU only after the script assertions pass. A
GCC host build is HOST_ONLY.

**Knowledge check:** Why should the denied type receive EACCES rather than
EPERM? It has pathspace; the missing permission is its path-specific
allow_attach rule.

## Step 2 — Audit the multi-hop transition statically

**Learning objective:** Explain why local settypeid rules can compose into a
path from ivi_ui_t through diag_helper_t to privileged can_hal_t.

**Prerequisites:** Host package installed; no QNX SDK needed.

**Command:**

~~~bash
secpol-audit check qnx_demo/mutants/M3_blast_escalate.secpol \
  --ifs qnx_demo/build_blast.ifs.in --no-secpolcompile
~~~

**Expected output:** A critical ESCALATION_CHAIN finding describing
ivi_ui_t -> diag_helper_t -> can_hal_t. Exit code 1 is expected for this
intentionally vulnerable policy.

**Explanation:** This is a static graph prediction. It does not prove that
a process attempted either transition or that the kernel granted it.

**Common failure and diagnosis:** Exit code 2 is a parser/input failure, not
a policy verdict. Run from the repository root and verify both paths.

**Evidence class:** STATIC_ONLY.

**Knowledge check:** Does a static path prove that a process traversed it
during a boot? No; that requires runtime observations.

## Step 3 — Replay and inspect syscall/kernel evidence

**Learning objective:** Separate syscall return values from kernel telemetry
and understand why historical replay is not a fresh boot.

**Prerequisites:** Host package and committed
evidence/blast/M3_blast_escalate.log.

**Command:**

~~~bash
secpol-audit blast qnx_demo/mutants/M3_blast_escalate.secpol \
  --ifs qnx_demo/build_blast.ifs.in \
  --expected-probes-file qnx_demo/blast_expected_probes.json \
  --log evidence/blast/M3_blast_escalate.log
~~~

**Expected output:** Evidence Completeness is COMPLETE for the committed
12-probe capture, with matching syscall/kernel evidence and no dropped events.
The vulnerable policy still has an escalation finding, so policy-finding exit
code 1 is expected.

**Explanation:** This command re-analyzes a committed historical capture.
KPROBE_JSON lines are syscall-level receipts; SECPOLEV_JSON lines are
kernel-event records. The analyzer must correlate compatible records by PID
and operation semantics. These checked-in logs are reference captures, not
a run made by the command above.

**Common failure and diagnosis:** PARTIAL means a required probe, event,
policy ID, final stats record, or correlation is missing. EEXIST is
inconclusive; dropped greater than zero prevents a complete claim. Check the
IFS schedule against the expected-probe manifest.

**Evidence class:** HISTORICAL_REPLAY; individual receipts may be
SYSCALL_ONLY_UNOBSERVABLE or OBSERVED_AND_CORRELATED.

**Knowledge check:** If a syscall says DENY but there is no matching kernel
event, may the run be labelled OBSERVED_AND_CORRELATED? No.

## Step 4 — Generate and review the weighted minimum-cut repair

**Learning objective:** Generate a separate repaired policy, inspect the
minimum-cost transition cut, and verify that review-only IPC edges remain.

**Prerequisites:** Host package installed. No QNX SDK is needed here.

**Command:**

~~~bash
mkdir -p codelab/build
secpol-audit fix qnx_demo/mutants/M3_blast_escalate.secpol \
  --out codelab/build/generated_fixed.secpol \
  --format json > codelab/build/mincut.json
python - <<'PY'
import json
r = json.load(open("codelab/build/mincut.json", encoding="utf-8"))
print("chains:", r["before_escalation_chains"], "->", r["after_escalation_chains"])
print("cut edges:", r["cut_edges"])
print("preserved review edges:", r["preserved_review_edges"])
assert r["verified_zero_escalation"] and r["after_escalation_chains"] == 0
assert r["cut_edges"] and r["preserved_review_edges"] > 0
PY
diff -u qnx_demo/mutants/M3_blast_escalate.secpol \
  codelab/build/generated_fixed.secpol
secpol-audit check codelab/build/generated_fixed.secpol --no-secpolcompile
~~~

Diff exit code 1 means the expected changes were displayed; it is not a
remediation failure.

**Expected output:** Nonzero chain count becomes zero; one or more selected
transition edges are listed; at least one review-only channel edge remains;
the generated policy passes static escalation analysis.

**Explanation:** The remediator computes a deterministic weighted min-cut over
escalation transitions, rewrites the selected rule(s), prunes orphaned
gain_priv entries, reparses the output, and verifies zero remaining paths.
Review-only channel_connect edges are not cut edges. Inspect the generated
diff instead of assuming which equal-cost edge is selected.

**Common failure and diagnosis:** Do not proceed if the after-chain count is
nonzero or preserved_review_edges is zero. Inspect the policy and analysis
inputs; do not treat an incomplete functional repair as a pass.

**Evidence class:** HOST_STATIC_REMEDIATION. This step does not invoke
secpolcompile, mkifs, or QEMU.

**Knowledge check:** Why is deleting every allow rule not a valid repair?
It may remove the attack path while destroying required service functionality.

## Step 5 — Compile and boot the exact generated output

**Learning objective:** Prove that the min-cut output, not a separately
authored fixture, is accepted by QNX and blocks the same runtime attack.

**Prerequisites:** QNX SDP 8.0, QEMU x86_64, and the host package.

**Command:**

~~~bash
bash codelab/run_generated_remediation.sh
~~~

**Expected output:** The script writes the generated policy and reviewable
diff, compiles that exact file with secpolcompile, builds an IFS with mkifs,
boots QEMU, and replays the fresh serial log. It must report
GENERATED_POLICY_QEMU: PASS, 12/12 PID-correlated probes, dropped=0, a
nonzero kernel policy ID, and the same first-hop attack denied with EPERM.

**Explanation:** The script starts from M3_blast_escalate.secpol, runs
secpol-audit fix, compiles the generated output, inserts that compiled binary
into a generated IFS buildfile, boots it, then analyzes the fresh capture.
It never substitutes codelab/starter/fixed.secpol.

**Common failure and diagnosis:** A compiler or mkifs failure is a failed
live validation. A missing completion marker, policy ID, probe, PID
correlation, or nonzero dropped count must fail the script. Inspect the saved
files under codelab/build and qnx_demo/build.

**Evidence class:** FRESH_QNX_QEMU only after every script assertion passes.

**Knowledge check:** Which file must be passed to secpolcompile?
codelab/build/generated_fixed.secpol, the exact automated output.

## Step 6 — Evidence lab: missing events and dropped telemetry

**Learning objective:** Distinguish STATIC_ONLY, SYSCALL_ONLY_UNOBSERVABLE,
and OBSERVED_AND_CORRELATED, and refuse to infer denial from absent telemetry.

**Prerequisites:** Understand KPROBE_JSON, SECPOLEV_JSON, and SECPOLEV_STATS.

**Command:**

~~~bash
cat codelab/evidence-lab.md
~~~

**Expected output:** Three evidence-state examples plus a missing/dropped
event case. A syscall receipt without a matching kernel witness is not
OBSERVED_AND_CORRELATED; dropped greater than zero prevents a complete claim.

**Explanation:** A missing event can result from an inactive reader, filter,
truncated log, early consumer exit, or dropped event. It is not a negative
kernel observation. An observed syscall denial remains syscall-level unless
a matching kernel event corroborates it.

**Common failure and diagnosis:** Do not correlate by PID alone. Match
operation kind and relevant ability range, target type, or exact path. Check
the final SECPOLEV_STATS record and require dropped=0 for a complete run.

**Evidence class:** CONCEPTUAL_EXAMPLES in the lab; use fresh QEMU logs for
live claims.

**Knowledge check:** If no SECPOLEV_JSON line appears for a syscall that
returned EPERM, what can be claimed? The syscall probe observed EPERM;
kernel corroboration is unavailable, so the event is unobservable.

## Step 7 — Independent minimal-repair challenge

**Learning objective:** Repair a separate graph with one justified transition
cut while preserving communication and device attach functionality.

**Prerequisites:** Host package installed.

**Command:**

~~~bash
cp codelab/starter/challenge.secpol codelab/build/my_answer.secpol
# Edit codelab/build/my_answer.secpol, then:
python codelab/check_challenge.py codelab/build/my_answer.secpol
~~~

**Expected output:** CHALLENGE VALIDATION: PASS; the baseline has an
escalation, the candidate has zero escalation paths, exactly one of two
settypeid transitions was removed, and channel communication plus sensor
attach/ability remain.

**Explanation:** Either one-edge cut that disconnects the untrusted web UI
from the privileged sensor path can be justified, provided required service
functionality is preserved.

**Common failure and diagnosis:** If a path remains, inspect both transition
edges. If minimality fails, too many or too few transitions were removed. If
a required permission is missing, restore it and choose a narrower cut.

**Evidence class:** HOST_STATIC_CHALLENGE.

**Knowledge check:** Why reject a candidate that removes both settypeid
rules when the graph is clean? It is an over-broad change, not the requested
minimal repair.

## Step 8 — Final host verification and evidence inventory

**Learning objective:** Separate tests of the tool from evidence that a QNX
target actually booted.

**Prerequisites:** Host package installed; QNX is optional.

**Command:**

~~~bash
pytest -q
python3 harness/verify_offline.py
git status --short
~~~

**Expected output:** Host tests pass; offline replay matches committed
reference logs; git status lists only intended source changes or artifacts.

**Explanation:** pytest verifies host behavior. verify_offline.py replays
historical logs. Only fresh successful runs of the QNX scripts with newly
written serial logs demonstrate the live tutorial exercises.

**Common failure and diagnosis:** If replay says logs are missing, retain
NOT RUN and follow its instructions. Do not substitute synthetic fixtures
or call a historical replay a new boot.

**Evidence class:** HOST_TESTS and HISTORICAL_REPLAY; fresh target evidence
must come from Steps 1 and 5.

**Knowledge check:** Can a green host-only CI badge prove mkifs built and
booted the generated policy? No.

## Troubleshooting

- **QNX tools not found:** Set QNX_ENV to the actual qnxsdp-env.sh path, or
  source it manually. The live scripts accept QNX_ENV=/path/to/qnxsdp-env.sh.
- **EACCES vs EPERM:** Both resource-manager domains have pathspace; missing
  allow_attach should return EACCES. Missing pathspace can yield EPERM.
- **EEXIST:** The path already exists. This is a collision and INCONCLUSIVE,
  not evidence of a policy denial.
- **QEMU timeout:** run_qemu.sh accepts an idle timeout only after
  SECPOL_AUDIT_DONE. A timeout before that marker fails.
- **Telemetry drops:** SECPOLEV_STATS with dropped>0 makes the capture
  incomplete. Do not infer denial from a missing event.
- **Multiple trace consumers:** Do not start competing sentry readers in
  one boot; the demo uses one trace reader.
