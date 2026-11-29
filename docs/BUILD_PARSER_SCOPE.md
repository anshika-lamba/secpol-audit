# Buildfile parser scope and trust boundaries

## What the host parser does

`parse_ifs_file()` reads a QNX 8.0 mkifs buildfile and expands explicit
`[+include]` directives in stream order. It supports one-shot includes
(`[+include] child.build`) and global include mode
(`[+include]`, subsequent file-specification lines, then `[-include]`).
Nested includes are expanded at the point where they occur. Repeated files
are ignored after their first inclusion, matching mkifs behavior; a cycle is
a parse error.

The resolver preserves the original file and line for each startup command.
The cross-file launch-order check compares the merged stream order, not
per-file line numbers. This matters when a service in an included file appears
before a `secpolpush` in the parent file.

The resolver applies defensive limits: 32 nested include levels, 128 distinct
files, and 8 MiB of combined buildfile input. Invalid UTF-8, missing includes,
cycles, and resource-limit exhaustion are structured parse failures. A path
containing a variable (for example `${QNX_TARGET}`) is rejected rather than
silently omitted from the analysis.

## Deliberate compatibility boundary

This is a security-oriented static subset, not a replacement for QNX `mkifs`.
QNX 8.0 also supports include lookup through `search` attributes, root/build
directories, and the QNX target tree. The host resolver currently checks the
process working directory and the including file's directory; it does not
evaluate mkifs variables, `search` attributes, or QNX SDK search roots.
Conditional include attributes are also rejected. If a build uses one of these
features, the parser returns an unsupported/parse diagnostic: do not treat
that result as a successful audit. Resolve the path explicitly for analysis,
or validate the complete build with the actual QNX 8.0 `mkifs` toolchain.

When called through the workspace service, recursive includes must resolve
inside the configured workspace root. This prevents a workspace buildfile from
causing the API to read files outside the workspace. The standalone CLI does
not apply a workspace boundary because it is intended for local developer use.

## Startup command classification

QNX 8.0 documents four mkifs startup-script internal commands:
`display_msg`, `procmgr_symlink`, `reopen`, and `waitfor`. Other commands
such as `sleep`, `echo`, and `pidin` are external executables, not mkifs
internals. The parser preserves that distinction. Foreground `echo` and
`pidin` are treated as transient diagnostic utilities by the service-identity
check; when backgrounded or launched through `on`, they are audited as
processes. `sleep` is not exempt, so a background `sleep 999 &` cannot vanish
from the service check.

The startup-script grammar is still a constrained static parser. It does not
emulate every mkifs modifier, variable expansion, or target-side execution
behavior. Unsupported syntax must remain visible as a limitation rather than
being interpreted as proof that the build is safe.

## Build Doctor confidence labels

Build Doctor findings are static diagnostics. Their category is
`STATIC_ANALYSIS` or `HEURISTIC`; the label `COMPILER_CONFIRMED` is reserved
for a future check that actually invokes the QNX compiler. A Build Doctor
PASS is not a substitute for a successful QNX `mkifs` build.

The policy-diff command also reports newly added and removed `allow_attach`
and `allow_link` grants in both structured output and the human-readable CLI
summary. Added grants participate in the privilege-expansion exit gate.

## Validation contract

The host test suite covers nested and global includes, in-place ordering,
cycle detection, unresolved variables, workspace escape rejection, invalid
UTF-8, external startup utilities, and comma-valued mkifs attributes. CI also
runs the repository's existing QEMU-evidence replay and host C checks.

These tests validate the implemented static subset and committed evidence.
They do not prove equivalence with the complete QNX mkifs parser, nor do they
replace a fresh QNX 8.0 compile and QEMU boot.
