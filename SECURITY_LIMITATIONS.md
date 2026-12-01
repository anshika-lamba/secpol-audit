# Security Limitations

1. **QNX SDK / Live QEMU**: Live `qcc` compilation, `secpolcompile`, and QEMU x86_64 TCG execution require QNX SDP 8.0 and are not verified in this sandbox.
2. **SHA-256 Evidence Hashes**: `EVIDENCE_MANIFEST.json` SHA-256 hashes detect content modification; they do not provide cryptographic provenance or authenticated signing.
3. **Static Preservation**: Preserving `protected_edges` in `remediate.py` proves static policy-edge survival, not full application-level functional equivalence.
4. **Unsupported Grammar Constructs**: Any unsupported security-relevant `.secpol` construct raises an explicit diagnostic rather than silently passing.
