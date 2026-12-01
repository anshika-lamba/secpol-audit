# 3-Minute Judge Demo Script

1. **Detect (0:00–0:45)**: Run `secpol-audit check qnx_demo/mutants/M3_blast_escalate.secpol --ifs qnx_demo/build_blast.ifs.in` to show privilege-escalation paths and startup-wiring findings.
2. **Explain & Diff (0:45–1:30)**: Run `secpol-audit diff qnx_demo/mutants/M0_blast_clean.secpol qnx_demo/mutants/M3_blast_escalate.secpol` to show semantic privilege expansion.
3. **Repair & Verify (1:30–2:30)**: Run `secpol-audit fix qnx_demo/mutants/M3_blast_escalate.secpol --ifs qnx_demo/build_blast.ifs.in --out /tmp/M3_remediated.secpol --receipt-out /tmp/receipt.json` to generate a constrained min-cut repair, re-parse it, and emit a fail-closed JSON receipt.
4. **Live QNX Evidence (2:30–3:00)**: Show `.github/workflows/qemu-sentry.yml` compiling the exact generated policy with `secpolcompile` and verifying 12/12 `KPROBE_JSON` + `SECPOLEV_JSON` witnesses.
