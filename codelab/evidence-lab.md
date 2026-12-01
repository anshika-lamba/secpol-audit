# Evidence lab: predictions, syscall receipts, and kernel witnesses

The examples below are illustrative teaching records, not fresh QNX captures.
Use the QEMU exercise logs for live evidence.

## STATIC_ONLY

A policy graph predicts a path from a type to a privileged sink. This supports
a statement about what the policy model permits. It does not prove that a
process attempted or completed the transition. No syscall receipt or kernel
event is present.

## SYSCALL_ONLY_UNOBSERVABLE

A probe records a syscall result:

~~~text
KPROBE_JSON:{"origin":"ivi_ui_t","op":"settypeid","target":"diag_helper_t","target_id":4,"pid":16388,"ret":-1,"outcome":"DENY","errno":1,"errno_name":"EPERM","stage":"spawn"}
~~~

If there is no matching SECPOLEV_JSON witness for that PID and operation, the
syscall result is observable but kernel corroboration is unavailable. Do not
upgrade it to OBSERVED_AND_CORRELATED.

## OBSERVED_AND_CORRELATED

A syscall receipt and kernel event agree on PID and operation:

~~~text
KPROBE_JSON:{"origin":"ivi_ui_t","op":"settypeid","target":"diag_helper_t","target_id":4,"pid":16388,"ret":-1,"outcome":"DENY","errno":1,"stage":"spawn"}
SECPOLEV_JSON:{"ts_ns":123456789,"pid":16388,"verdict":"DENIED","proc":"proc/boot/kprobe","type":"ivi_ui_t","kind":"ability","ability":"settypeid"}
~~~

In a real analysis, also check operation-specific target/range or path
semantics; PID equality alone is not enough to match unrelated events.

## Missing and dropped telemetry are not proof of denial

~~~text
KPROBE_JSON:{"origin":"ivi_ui_t","op":"settypeid","target":"diag_helper_t","pid":16388,"ret":-1,"outcome":"DENY","errno":1,"stage":"spawn"}
SECPOLEV_STATS: ok=99 denied=1 dropped=1
~~~

The syscall receipt says the probe observed EPERM, but dropped=1 means at
least one kernel event was lost. A missing matching event cannot prove denial
at the kernel-telemetry layer, and the capture cannot be described as complete.

A missing event can reflect an inactive reader, a filter, truncation, an early
consumer exit, or trace-buffer loss. Absence is not a negative kernel witness.
A nonzero dropped count must downgrade completeness.

## Learner exercise

1. Compare KPROBE_JSON and SECPOLEV_JSON fields in a committed capture.
2. Remove a matching event from a copy of the log: classification must become
   unobservable/incomplete, not a new denial.
3. Set the final stats record to dropped=1: the run must no longer be called
   complete.
