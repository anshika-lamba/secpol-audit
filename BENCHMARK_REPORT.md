# Benchmark Report: `secpol-audit` vs `qnx-blueprint`

| Dimension | `secpol-audit` (Observed) | `qnx-blueprint` (Publicly Claimed) | Assessment |
|---|---|---|---|
| **Technical Correctness** | 246 host pytest tests passing; fail-closed parser & receipt validation | Publicly documented QNX tooling | Strong host-side verification; live QNX execution delegated to CI |
| **QNX-Specific Engineering** | `.secpol` + `.build`/IFS cross-file wiring, `secpol_get_type_id`, `libsecpolev` correlation | QNX-focused architecture | Differentiated cross-file startup + policy wiring |
| **Security Analysis Depth** | Min-cut remediation with `protected_edges`, exhaustive small-graph oracle, semantic diff | Architecture/design focus | Strongest in privilege-escalation & wiring analysis |
| **Runtime Validation** | Historical logs + QEMU workflow; local QNX SDK unavailable (`NOT RUN`) | Publicly claimed demos | Honest separation of static, offline replay, and live QNX |
| **Reproducibility** | Zero-dependency Python core, `EVIDENCE_MANIFEST.json`, clean ZIP packaging | PyPI package | Reproducible offline; live QNX requires SDP 8.0 |
