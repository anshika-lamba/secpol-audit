# Buildfile parser scope and trust boundaries

## What the host parser does

`parse_ifs_file()` reads a QNX 8.0 mkifs buildfile and expands explicit
`[+include]` directives in stream order. It supports one-shot includes
(`[+include] child.build`) and global include mode
(`[+include]`, subsequent file-specification lines, then `[-include]`).
Nested includes are expanded at the point where they occur. Repeated files
are ignored after their first inclusion; a cycle is a parse error. QNX emits a
diagnostic for repeated includes; this parser currently suppresses that warning.

The resolver preserves the original file and line for each startup command.
The cross-file launch-order check compares the merged stream order, not
per-file line numbers. This matters when a service in an included file appears
before a `secpolpush` in the parent file.

The resolver applies defensive limits: 32 nested include levels, 128 distinct
files, and 8 MiB of combined buildfile input. Invalid UTF-8, required missing
includes, cycles, and resource-limit exhaustion are structured parse failures.
A missing include marked `+optional` is skipped, as mkifs specifies. Defined
host variables in include/search paths are expanded; unresolved variables are
rejected rather than silently omitted from the analysis.

## Deliberate compatibility boundary

This is a security-oriented static subset, not a replacement for QNX `mkifs`.
The resolver checks the process working directory, explicit `search=` paths,
the host `MKIFS_PATH` environment variable, and the including file's directory.
It does not model the `mkifs -r` root-directory option or every SDK-specific
search rule. Conditional `?+include` / `?-include` attributes and unresolved
variables are rejected. If a build relies on an unsupported search mechanism,
the parser returns an unsupported/parse diagnostic: do not treat that result
as a successful audit. Validate the complete build with the actual QNX 8.0
`mkifs` toolchain.

When called through the workspace service, recursive includes must resolve
inside the configured workspace root. This prevents a workspace buildfile from
causing the API to read files outside the workspace. The standalone CLI does
not apply a workspace boundary because it is intended for local developer use.

## Startup command classification

QNX 8.0 documents four mkifs startup-script internal commands:
`display_msg`, `procmgr_symlink`, `reopen`, and `waitfor`. Other commands
such as `sleep`, `echo`, and `pidin` are external executables, not mkifs
internals. `secpolpush` is also an external executable, but it has a dedicated
policy-load role and is excluded from ordinary daemon identity checks. The
parser preserves the internal/external distinction. Foreground `echo` and
`pidin` are treated as transient diagnostic utilities by the service-identity
check; when backgrounded or launched through `on`, they are audited as
processes. Foreground `sleep` is treated as a blocking utility rather than a
daemon; a background `sleep 999 &` is audited and cannot vanish from the
service check.

The startup-script grammar is still a constrained static parser. It honors
`+external` / `-external` modifiers because they change whether the four internal
commands are executed as external programs. Other mkifs modifiers and
target-side execution behavior are not fully emulated. Unsupported syntax
must remain visible as a limitation rather than being interpreted as proof
that the build is safe.

## Build Doctor confidence labels

Build Doctor findings are static diagnostics. Their category is
`STATIC_ANALYSIS` or `HEURISTIC`; the label `COMPILER_CONFIRMED` is reserved
for a future check that actually invokes the QNX compiler. A Build Doctor
PASS is not a substitute for a successful QNX `mkifs` build.

The policy-diff command reports added/removed `allow_attach` and `allow_link`
grants, privileged channel-connect changes, custom class permissions, and
privilege-chain changes in structured and human-readable output. New privileged
grants participate in the privilege-expansion exit gate.

## Validation contract

The host test suite covers nested and global includes, in-place ordering,
cycle detection, optional includes, explicit `search=` and `MKIFS_PATH` lookup,
unresolved variables, workspace escape rejection, invalid UTF-8, external
startup utilities/modifiers, and comma-valued mkifs attributes. CI also
runs the repository's existing QEMU-evidence replay and host C checks.

These tests validate the implemented static subset and committed evidence.
They do not prove equivalence with the complete QNX mkifs parser, nor do they
replace a fresh QNX 8.0 compile and QEMU boot.

## Startup-script grammar boundary (conformance-checked)

The mkifs documentation says startup scripts are "parsed by mkifs and executed by procnto, not a shell". The parser follows that
and refuses, rather than guesses, anything it cannot model. The full table, with the documented basis of each case and the
parser's measured outcome, is generated into [`MKIFS_CONFORMANCE.md`](MKIFS_CONFORMANCE.md) (`secpol-audit ifs-conformance`).

* **Host-file scripts.** `[+script] startup.sh` is resolved with include-style search (working directory, `search=` paths,
  `MKIFS_PATH`, the including file's directory), parsed with the same grammar as inline scripts, merged in stream order, and
  reported with the host file's own path and line. A script that cannot be found is a parse error even under `+optional`,
  because a script that cannot be read cannot be audited. Parsing bare text (no file context) refuses it. *Before this, such a
  line produced zero commands and disabled every wiring check.*
* **Modifiers.** Only the documented set is accepted: `argv0=`, `cpu=`, `+/-external`, `pri=`, `sched_aps=`, `+/-session`.
  `uid`/`gid`/`perms` are file attributes, not script modifiers, so they and any unknown modifier are rejected, as are several
  adjacent bracket groups.
* **Unresolvable command names.** `${VAR}`, `$(...)`, backticks and subshell parentheses in command position are rejected.
* **`on` flags.** A repeated `-T` or `-u` is rejected because the effective type or user would be ambiguous.
* **Line continuation.** A trailing backslash inside an inline script is rejected: mkifs documents that inside inline files a
  backslash is an escape character and cannot join lines, so joining (as a shell would) would misread the script.
* **Shell syntax that is not shell.** Pipes, redirection, `&&` and a mid-line `&` are passed to the command as ordinary
  arguments. The parser records them and `IFS_SHELL_SYNTAX_IGNORED` reports that whatever was written after them never starts
  (for example `secpolpush p.bin && svc &`).
* **Undocumented `;`.** `;` is treated as a command separator. mkifs does not document it, so this is a conservative
  over-approximation, recorded as such in the table.

The expectations come from the QNX 7.1 edition of the mkifs reference; confirm against the 8.0 edition and a real `mkifs` build.
