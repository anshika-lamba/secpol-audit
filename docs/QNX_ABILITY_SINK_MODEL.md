# QNX 8.0 ability sink model

This page describes the default high-impact ability subset used by the static blast-radius analyzer. It is not a complete implementation of every QNX ability or every UID/GID-dependent policy rule.

## Explicitly modeled as high-impact sinks

- `default_priv`: treated conservatively as a sink because QNX documents that it can grant a type the default abilities that procnto would otherwise give to root. It does **not** imply that every possible ability is granted; the effective set depends on procnto defaults and explicit exclusions. The official `secpol` example shows `default_priv -mem_phys`.
- `xprocess_able`: treated as a sink because QNX marks it privileged and defines it as the ability to change another process's abilities.
- `spawn_setuid` and `spawn_setgid`: treated as root-level sinks when their subranges include UID/GID 0, or when unrestricted. Nonzero-only ranges are not classified as root-level sinks by this model; they remain privileged QNX abilities and require deployment-specific review.
- `setuid` and `setgid`: retain the existing root-level rule: unrestricted ranges or ranges containing ID 0 are sinks. Nonzero-only ranges are not root-level sinks. Unlocking these abilities remains separately sensitive.
- `gain_priv`: unrestricted or unbounded forms are conservatively treated as sinks; explicit arguments are checked against the configured high-impact ability set and credential-changing abilities.

The default list remains configurable through `SinkConfig`. The analyzer does not claim that abilities outside this subset are harmless; it deliberately separates modeled escalation sinks from review-only policy surface.

## QNX source basis

- [QNX SDP 8.0 `secpol` utility example](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html): documents `default_priv -mem_phys` and explains that default abilities depend on procnto's root/non-root defaults.
- [QNX SDP 8.0 Abilities Reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities_reference.html): marks `spawn_setuid`, `spawn_setgid`, and `xprocess_able` as privileged; `xprocess_able` changes another process's abilities.

## Validation boundary

Host tests cover the modeled classification and ensure the pinned J24 policy's nonzero `1310-1316` spawn credential ranges are not mislabeled as root-level sinks. A minimal QNX 8.0 policy probe containing `default_priv`, `xprocess_able`, `spawn_setuid:0`, and `spawn_setgid:0` is included in the live `secpolcompile` oracle corpus. Compiler acceptance is pending the path-filtered QNX workflow run after merge. No runtime or physical-hardware claim is made by these static tests.
