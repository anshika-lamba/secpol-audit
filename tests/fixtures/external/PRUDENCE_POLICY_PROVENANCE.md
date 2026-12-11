# Provenance: merged PRUDENCE QNX 8.0 policy

- Upstream repository: https://github.com/AtlasRoX/Prudence-Rover
- Immutable commit: `af9c41d997f90582cb1c69f77350d0fc198fa998`
- Original path: `qnx/image/policy.secpol`
- Local snapshot: `prudence_rover_qnx8_merged_policy.secpol`
- Source classification: upstream merged system policy plus PRUDENCE-specific policy, as committed by the upstream project.
- License: the upstream repository is MIT licensed; attribution is retained here.
- Runtime scope: the accompanying audit boots this policy under QNX 8.0 QEMU x86_64 TCG with a minimal probe. It does not boot the upstream rover application or validate the rover's simulator, motor controller, safety case, or deployment claims.

The policy file is kept byte-for-byte as retrieved from the immutable upstream commit. The QNX workflow records SHA-256 values for the source, compiled policy, IFS image, and serial log.
