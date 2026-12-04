# QNX architecture validation status

The QNX 8.0 workflow currently proves live boot and policy behavior on x86_64 QEMU TCG.

The AArch64 workflow step is deliberately a **cross-compilation smoke test only**:
- it selects QNX's `gcc_ntoaarch64le` compiler variant;
- it writes outputs to a separate `qnx_demo/build-aarch64le` directory so it cannot reuse x86_64 build products;
- it verifies the ELF class, byte order, and `e_machine` value of the produced executable.

This does not prove that an AArch64 QNX image boots, that the security-policy scenarios execute on AArch64, or that runtime behavior matches x86_64.

QNX SDP 8.0 documents the AArch64 compiler target as `gcc_ntoaarch64le`. A bootable QEMU AArch64 image additionally needs an appropriate AArch64 board startup/BSP component and an AArch64-compatible IFS build configuration. The baseline-only x86_64 workflow must not be described as providing that runtime capability.

Full AArch64 parity remains blocked until the required QEMU-virt BSP/startup component is available in the licensed CI installation. The future runtime gate must build a genuine AArch64 IFS, boot it with `qemu-system-aarch64`, and verify the same exploit/remediation assertions against captured serial evidence. No architecture-parity claim should be made before that gate passes.
