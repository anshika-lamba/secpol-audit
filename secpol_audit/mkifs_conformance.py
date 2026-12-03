"""HOST_STATIC parser boundary checks; not QNX execution evidence.

The QNX_7_1_DOC_TABLE baseline below is documentation-derived only. Live
QNX_8_0_LIVE_ORACLE results are produced separately by oracle_diff.py using
the installed QNX SDP 8.0 mkifs executable. Never conflate the two.


``secpol-audit`` does not claim to *be* mkifs. What it can promise, and what this table
checks, is the property that matters for a security auditor: **a construct either is modelled
or is refused with a diagnostic; it is never silently ignored.**

Each case states the construct, where the mkifs documentation describes it, the outcome the
auditor *should* produce, and what the parser actually produces (evaluated on demand).  The
expected outcomes follow the QNX Utilities Reference entry for ``mkifs`` (the text consulted was
the 7.1 edition; confirm against the 8.0 edition and a real ``mkifs`` run for your build).

Outcome vocabulary
------------------
``accepted``            parsed and modelled (optionally with the executables it found)
``accepted+RULE``       parsed, and the named finding is emitted
``diagnostic:CODE``     refused with a structured ParseDiagnostic (never a PASS)
"""

from __future__ import annotations

import os
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from secpol_audit.checks import run_ifs_checks
from secpol_audit.ir import ParseDiagnostic
from secpol_audit.parser_ifs import parse_ifs_file

BOOT = "[virtual=x86_64,multiboot] boot = {\n startup-x86\n procnto-smp-instr\n}\n"
DOC_SCRIPT = "mkifs: Script files"
DOC_ATTR = "mkifs: Buildfiles / Attributes"
DOC_INCLUDE = "mkifs: include attribute"
DOC_ON = "on utility (QNX Utilities Reference)"
UNDOC = "not documented by mkifs"


@dataclass(frozen=True)
class Case:
    id: str
    construct: str
    basis: str
    expect: str
    body: str = ""  # startup-script body (wrapped in an inline [+script] block)
    files: dict[str, str] = field(default_factory=dict)  # or a full file set (main.build is the root)
    commands: tuple[str, ...] | None = None  # expected non-builtin executables, if checked


def _s(id_: str, construct: str, basis: str, expect: str, body: str, commands: tuple[str, ...] | None = None) -> Case:
    return Case(id_, construct, basis, expect, body=body, commands=commands)


def _f(id_: str, construct: str, basis: str, expect: str, files: dict[str, str], commands: tuple[str, ...] | None = None) -> Case:
    return Case(id_, construct, basis, expect, files=files, commands=commands)


CASES: tuple[Case, ...] = (
    # --- script modifiers (documented set: argv0, cpu, external, pri, sched_aps, session) ---
    _s("MOD-01", "[+session] on a command", DOC_SCRIPT, "accepted", "[+session] ksh &", ("ksh",)),
    _s("MOD-02", "several modifiers in one bracket list", DOC_SCRIPT, "accepted", "[+session pri=35 sched_aps=DebugReserve] ksh &", ("ksh",)),
    _s("MOD-03", "[argv0=...] modifier", DOC_SCRIPT, "accepted", "[argv0=uncompress] compress filename.Z", ("compress",)),
    _s("MOD-04", "[cpu=N] and [cpu=*]", DOC_SCRIPT, "accepted", "[cpu=0] my_program &\n[cpu=*] other_program &", ("my_program", "other_program")),
    _s("MOD-05", "[pri=20f] priority and policy", DOC_SCRIPT, "accepted", "[pri=20f] devc-con -n9 &", ("devc-con",)),
    _s("MOD-06", "[-external] keeps an internal command internal", DOC_SCRIPT, "accepted", "[-external] display_msg hello", ()),
    _s("MOD-07", "[+external] makes display_msg an external program", DOC_SCRIPT, "accepted", "[+external] display_msg hello", ("display_msg",)),
    _s("MOD-08", "conditional ?+external", DOC_ATTR, "diagnostic:UNSUPPORTED_CONSTRUCT", "[?+external] x &"),
    _s("MOD-09", "unknown modifier", UNDOC, "diagnostic:UNSUPPORTED_CONSTRUCT", "[frob=1] svc &"),
    _s("MOD-10", "uid/gid as script modifiers (they are file attributes)", DOC_SCRIPT, "diagnostic:UNSUPPORTED_CONSTRUCT", "[uid=0 gid=0] svc &"),
    _s("MOD-11", "perms as a script modifier", DOC_SCRIPT, "diagnostic:UNSUPPORTED_CONSTRUCT", "[perms=0777] svc &"),
    _s("MOD-12", "adjacent bracket groups (documented as incorrect)", DOC_ATTR, "diagnostic:UNSUPPORTED_CONSTRUCT", "[uid=0] [gid=0] svc &"),
    _s("MOD-13", "value modifier with no value", DOC_SCRIPT, "diagnostic:UNSUPPORTED_CONSTRUCT", "[pri=] svc &"),
    _s("MOD-14", "+external and -external together", DOC_SCRIPT, "diagnostic:UNSUPPORTED_CONSTRUCT", "[+external -external] x"),
    # --- the `on` launcher ---
    _s("ON-01", "on -T/-u in either order", DOC_ON, "accepted", "on -T svc_t -u 1:1 svc &\non -u 1:1 -T svc2_t svc2 &", ("svc", "svc2")),
    _s("ON-02", "attached -Ttype form", DOC_ON, "accepted", "on -Tsvc_t svc &", ("svc",)),
    _s("ON-03", "repeated -T (effective type ambiguous)", UNDOC, "diagnostic:UNSUPPORTED_CONSTRUCT", "on -T a_t -T b_t svc &"),
    _s("ON-04", "repeated -u (effective user ambiguous)", UNDOC, "diagnostic:UNSUPPORTED_CONSTRUCT", "on -u 1:1 -u 2:2 -T t_t svc &"),
    _s("ON-05", "unknown on flag", DOC_ON, "diagnostic:UNSUPPORTED_CONSTRUCT", "on -z foo -T t_t svc &"),
    _s("ON-06", "on with no command", DOC_ON, "diagnostic:PARSE_ERROR", "on -T t_t"),
    # --- command names the auditor cannot resolve ---
    _s("NAME-01", "variable in command position", DOC_ATTR, "diagnostic:UNSUPPORTED_CONSTRUCT", "${SVC} &"),
    _s("NAME-02", "command substitution", DOC_SCRIPT, "diagnostic:UNSUPPORTED_CONSTRUCT", "$(echo svc) &"),
    _s("NAME-03", "backtick substitution", DOC_SCRIPT, "diagnostic:UNSUPPORTED_CONSTRUCT", "`echo svc` &"),
    _s("NAME-04", "subshell", DOC_SCRIPT, "diagnostic:UNSUPPORTED_CONSTRUCT", "(svc &)"),
    _s("NAME-05", "variable as the target of on", DOC_ATTR, "diagnostic:UNSUPPORTED_CONSTRUCT", "on -T t_t ${SVC} &"),
    # --- shell syntax: not interpreted by mkifs/procnto, so the operator is an argument ---
    _s("SH-01", "pipe", DOC_SCRIPT, "accepted+IFS_SHELL_SYNTAX_IGNORED", "svc_a | svc_b &", ("svc_a",)),
    _s("SH-02", "&& chaining", DOC_SCRIPT, "accepted+IFS_SHELL_SYNTAX_IGNORED", "svc_a && svc_b &", ("svc_a",)),
    _s("SH-03", "output redirection", DOC_SCRIPT, "accepted+IFS_SHELL_SYNTAX_IGNORED", "svc_a > /dev/null &", ("svc_a",)),
    _s("SH-04", "ampersand in the middle of a line", DOC_SCRIPT, "accepted+IFS_SHELL_SYNTAX_IGNORED", "svc_a & svc_b &", ("svc_a",)),
    _s("SH-05", "operator inside quotes is just text", DOC_SCRIPT, "accepted", 'svc_a "x|y" &', ("svc_a",)),
    _s("SH-06", "secpolpush chained with &&", DOC_SCRIPT, "accepted+IFS_SHELL_SYNTAX_IGNORED", "secpolpush p.bin && svc &", ("secpolpush",)),  # svc is an *argument*: it never starts
    _s("SH-07", "semicolon between commands (treated as a separator; over-approximates)", UNDOC, "accepted", "a_cmd & ; b_cmd &", ("a_cmd", "b_cmd")),
    # --- internal commands, environment, quoting, continuation ---
    _s("INT-01", "internal commands", DOC_SCRIPT, "accepted", "waitfor /dev/x 5\nreopen /dev/con1\ndisplay_msg hi\nprocmgr_symlink /a /b", ()),
    _s("ENV-01", "environment assignment before a command", DOC_SCRIPT, "accepted", "PATH=/proc/boot svc &", ("svc",)),
    _s("QUOTE-01", "unterminated quote", DOC_ATTR, "diagnostic:PARSE_ERROR", 'svc "unterminated &'),
    _s("CONT-01", "backslash-newline inside an inline script (not a continuation)", DOC_ATTR, "diagnostic:UNSUPPORTED_CONSTRUCT", "on -T svc_t \\\n -u 1:1 svc &"),
    # --- script files and includes (file level) ---
    _f("FILE-01", "[+script] host-file startup script", DOC_ATTR, "accepted", {"main.build": BOOT + "[+script] startup.sh\n", "startup.sh": "unsafe_svc &\n"}, ("unsafe_svc",)),
    _f("FILE-02", "host-file script that cannot be found", DOC_ATTR, "diagnostic:PARSE_ERROR", {"main.build": BOOT + "[+script] startup.sh\n"}),
    _f("FILE-03", "inline and host-file scripts merge in order", DOC_ATTR, "accepted",
       {"main.build": BOOT + "[+script] a.script = {\n a_first &\n}\n[+script] b.sh\n", "b.sh": "b_second &\n"}, ("a_first", "b_second")),
    _f("FILE-04", "host-file script obeys the modifier rules", DOC_SCRIPT, "diagnostic:UNSUPPORTED_CONSTRUCT",
       {"main.build": BOOT + "[+script] startup.sh\n", "startup.sh": "[uid=0] svc &\n"}),
    _f("FILE-05", "[+script] name=hostfile form", DOC_ATTR, "diagnostic:PARSE_ERROR", {"main.build": BOOT + "[+script] .script=startup.sh\n", "startup.sh": "svc &\n"}),
    _f("FILE-06", "host-file script followed by more file lines", DOC_ATTR, "accepted",
       {"main.build": BOOT + "[+script] startup.sh\nlibc.so\n", "startup.sh": "svc &\n"}, ("svc",)),
    _f("FILE-07", "unterminated inline script", DOC_ATTR, "diagnostic:PARSE_ERROR", {"main.build": BOOT + "[+script] .script = {\n svc &\n"}),
    _f("INC-01", "[+include] one-shot", DOC_INCLUDE, "accepted", {"main.build": BOOT + "[+include] child.build\n", "child.build": "[+script] .script = {\n child_svc &\n}\n"}, ("child_svc",)),
    _f("INC-02", "conditional [?+include]", DOC_INCLUDE, "diagnostic:UNSUPPORTED_CONSTRUCT", {"main.build": BOOT + "[?+include] child.build\n", "child.build": ""}),
    _f("INC-03", "required include that is missing", DOC_INCLUDE, "diagnostic:PARSE_ERROR", {"main.build": BOOT + "[+include] nope.build\n"}),
    _f("INC-04", "[+include +optional] that is missing is skipped", DOC_INCLUDE, "accepted", {"main.build": BOOT + "[+include +optional] nope.build\n"}, ()),
    _f("INC-05", "circular include", DOC_INCLUDE, "diagnostic:PARSE_ERROR", {"main.build": BOOT + "[+include] main.build\n"}),
    _f("INC-06", "unresolved variable in an include path", DOC_INCLUDE, "diagnostic:UNSUPPORTED_CONSTRUCT", {"main.build": BOOT + "[+include] ${SECPOL_AUDIT_UNSET_VAR}/c.build\n"}),
)


def _run(case: Case) -> tuple[str, list[str], str]:
    """Evaluate one case; return (outcome, executables, detail)."""
    files = dict(case.files) if case.files else {"main.build": BOOT + "[+script] .script = {\n" + case.body + "\n}\n"}
    cwd = os.getcwd()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for name, text in files.items():
            (root / name).write_text(text, encoding="utf-8")
        os.chdir(root)
        try:
            ir = parse_ifs_file(root / "main.build")
            findings = {f.rule_id for f in run_ifs_checks(ir)}
            exes = [c.executable for c in ir.commands if c.executable and not c.is_builtin]
            outcome = "accepted"
            if "IFS_SHELL_SYNTAX_IGNORED" in findings:
                outcome += "+IFS_SHELL_SYNTAX_IGNORED"
            return outcome, exes, ""
        except ParseDiagnostic as exc:
            return f"diagnostic:{exc.code}", [], exc.message
        finally:
            os.chdir(cwd)


def evaluate() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for case in CASES:
        outcome, exes, detail = _run(case)
        ok = outcome == case.expect and (case.commands is None or tuple(exes) == case.commands)
        rows.append(
            {
                "id": case.id, "construct": case.construct, "basis": case.basis, "expect": case.expect,
                "outcome": outcome, "executables": exes, "ok": ok, "detail": detail,
            }
        )
    return rows


def silent_ignore_count(rows: list[dict[str, Any]]) -> int:
    """Cases that should have been refused or flagged but were plainly accepted."""
    return sum(1 for r in rows if r["expect"] != "accepted" and r["outcome"] == "accepted")


def render_markdown(rows: list[dict[str, Any]] | None = None) -> str:
    rows = rows if rows is not None else evaluate()
    matched = sum(1 for r in rows if r["ok"])
    out = [
        "# mkifs conformance table (generated)",
        "",
        "Generated by `python -m secpol_audit.mkifs_conformance --markdown`; a test fails if this file drifts from the code.",
        "",
        "`secpol-audit` is a security-oriented static subset of the mkifs buildfile grammar, **not a replacement for mkifs**.",
        "**Classification: QNX_7_1_DOC_TABLE / HOST_STATIC.** This is not a live QNX 8.0 result.",
        "Live results must be generated by `python -m secpol_audit.oracle_diff` and are labelled `QNX_8_0_LIVE_ORACLE`.",
        "",
        "The property this table checks is narrower and testable: a documented construct is either modelled, or refused with a",
        "diagnostic, or flagged, and is **never silently ignored**. Expected outcomes follow the QNX Utilities Reference entry",
        "for `mkifs` (the 7.1 edition was the text consulted; confirm against the 8.0 edition and a real `mkifs` run).",
        "",
        f"**{matched}/{len(rows)} cases match their expected outcome; {silent_ignore_count(rows)} silently-ignored constructs.**",
        "",
        "| ID | Construct | Documented in | Expected | Parser outcome | Match |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        construct = r["construct"].replace("|", "\\|")
        out.append(f"| {r['id']} | {construct} | {r['basis']} | `{r['expect']}` | `{r['outcome']}` | {'yes' if r['ok'] else '**NO**'} |")
    out += [
        "",
        "## What this does not show",
        "",
        "- It does not show equivalence with mkifs: attributes that do not affect startup behaviour (for example `compress`, `image`,",
        "  `pagesizes`) are outside the security model and are not enumerated here.",
        "- Classification: `QNX_7_1_DOC_TABLE` (documentation baseline) and `HOST_STATIC` (local parser execution).",
        "- It does not execute mkifs or procnto; every expectation comes from documentation, not from observing the real tool.",
        "- Rows marked *not documented by mkifs* record a conservative modelling choice, not a documented behaviour.",
        "",
    ]
    return "\n".join(out)


def register(sub: Any) -> None:
    p = sub.add_parser("ifs-conformance", help="Show how the buildfile parser treats documented mkifs constructs (modelled / refused / flagged)")
    p.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    p.set_defaults(func=_cmd)


def _cmd(args: Any) -> int:
    import json

    rows = evaluate()
    if args.format == "json":
        sys.stdout.write(json.dumps(rows, indent=2) + "\n")
    elif args.format == "markdown":
        sys.stdout.write(render_markdown(rows))
    else:
        for r in rows:
            sys.stdout.write(f"{'ok ' if r['ok'] else 'BAD'} {r['id']:<8} {r['construct'][:58]:<58} -> {r['outcome']}\n")
        sys.stdout.write(f"\n{sum(1 for r in rows if r['ok'])}/{len(rows)} match; silently ignored: {silent_ignore_count(rows)}\n")
    return 0 if all(r["ok"] for r in rows) else 1


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--markdown", action="store_true")
    a = ap.parse_args()
    rows = evaluate()
    sys.stdout.write(render_markdown(rows) if a.markdown else "\n".join(f"{r['id']} {r['outcome']}" for r in rows) + "\n")
