"""``secpol-audit trace``: correlate a kernel trace with the static security policy.

Input is the *text* output of QNX ``traceprinter`` (its documented line format), not the binary
``.kev`` file; decoding ``.kev`` is QNX's job and is deliberately not re-implemented here.

What it does
------------
* Reconstructs ``ConnectAttach`` attempts (who, to whom, outcome, errno) from ``KER_CALL`` /
  ``KER_EXIT`` pairs.  The calling process is the one that most recently ran on that CPU
  (``THREAD :THRUNNING``), which is exact when no events were lost.
* Aggregates edges and call timing, then compares each edge with the **static policy**:
  a connection the kernel allowed but the policy does not grant, or one it refused although the
  policy grants it, is reported.
* Fails closed: no ConnectAttach events, unmatched enter/exit pairs or many unparseable lines
  are findings, never a silent PASS.

What it does not do
-------------------
* No validation against a real QNX target is claimed; the parser is tested on the line shapes
  published in the QNX documentation and on synthetic traces.
* Timestamps are raw ``traceprinter`` ticks (32-bit, wrap-corrected).  They are converted to
  time only if ``--cycles-per-sec`` is given.
* Process-to-type mapping comes from the startup script (``on -T``) or ``--type-map``; processes
  that cannot be mapped are reported as such, not guessed.
"""

from __future__ import annotations

import json
import re
import statistics
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from secpol_audit.ir import Finding, Severity, SourceSpan
from secpol_audit.parser_ifs import parse_ifs_file
from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.paths import analyze_paths

TRACE_SCHEMA = "secpol-audit.trace/1"
EPERM = 1
TICK_WRAP = 1 << 32
_EVENT_RE = re.compile(r"^t:(0x[0-9a-fA-F]+)\s+CPU:(\d+)\s+([A-Za-z_]+)\s*:\s*([A-Za-z0-9_]+)(?:/(\d+))?(.*)$")
_CONT_RE = re.compile(r"^\s+([A-Za-z_][\w\->\.\(\)]*):(.*)$")
_KV_RE = re.compile(r"([A-Za-z_][\w\->\.\(\)]*):([^\s,]+)")
_HEADER_RE = re.compile(r"^(TRACEPRINTER|TRACEPARSER)\b|^\s*--\s*HEADER|^\s*TRACE_[A-Z_]+::")


def _int(v: str | None) -> int | None:
    try:
        return int(v, 0) if v is not None else None
    except ValueError:
        return None


@dataclass
class Attempt:
    tick: int
    cpu: int
    src_pid: int
    dst_pid: int | None
    line: int
    exit_tick: int | None = None
    errno: int | None = None
    ok: bool | None = None  # None = never saw the exit


@dataclass
class TraceModel:
    path: str = "<trace>"
    names: dict[int, str] = field(default_factory=dict)
    ppid: dict[int, int] = field(default_factory=dict)
    attempts: list[Attempt] = field(default_factory=list)
    lines_total: int = 0
    lines_recognized: int = 0
    lines_unrecognized: int = 0
    first_unrecognized: list[tuple[int, str]] = field(default_factory=list)
    unmatched_exit: int = 0
    tick_wraps: int = 0
    first_tick: int | None = None
    last_tick: int | None = None

    def name_of(self, pid: int | None) -> str:
        if pid is None:
            return "pid:?"
        raw = self.names.get(pid)
        return PurePosixPath(raw).name if raw else f"pid:{pid}"

    @property
    def unmatched_enter(self) -> int:
        return sum(1 for a in self.attempts if a.ok is None)


def parse_traceprinter(lines: Iterable[str], path: str = "<trace>") -> TraceModel:
    """Parse traceprinter text. Never raises on malformed input: unknown lines are counted."""
    m = TraceModel(path=path)
    cur: dict[int, tuple[int, int]] = {}  # cpu -> (pid, tid)
    pending: dict[tuple[int, int], Attempt] = {}
    last_raw: int | None = None
    wraps = 0
    open_event: dict[str, Any] | None = None  # PROCCREATE_NAME continuation record

    def flush_open() -> None:
        nonlocal open_event
        if open_event is not None:
            pid, name, ppid = _int(open_event["f"].get("pid")), open_event["f"].get("name"), _int(open_event["f"].get("ppid"))
            if pid is not None:
                if name:
                    m.names[pid] = name
                if ppid is not None:
                    m.ppid[pid] = ppid
            open_event = None

    for lineno, raw in enumerate(lines, 1):
        text = raw.rstrip("\n")
        m.lines_total += 1
        if not text.strip():
            continue
        cont = _CONT_RE.match(text)
        if cont and open_event is not None and not text.startswith("t:"):
            open_event["f"][cont.group(1)] = cont.group(2).strip()
            m.lines_recognized += 1
            continue
        ev = _EVENT_RE.match(text)
        if ev:
            flush_open()
            m.lines_recognized += 1
            raw_tick, cpu, cls, name, _num, rest = int(ev.group(1), 16), int(ev.group(2)), ev.group(3), ev.group(4), ev.group(5), ev.group(6)
            if last_raw is not None and raw_tick + (TICK_WRAP >> 1) < last_raw:
                wraps += 1
            last_raw = raw_tick
            tick = wraps * TICK_WRAP + raw_tick
            m.first_tick = tick if m.first_tick is None else m.first_tick
            m.last_tick = tick
            fields = {k: v for k, v in _KV_RE.findall(rest)}
            if cls == "PROCESS" and name in ("PROCCREATE_NAME", "PROCCREATE"):
                open_event = {"f": dict(fields)}
            elif cls == "THREAD" and name == "THRUNNING":
                pid, tid = _int(fields.get("pid")), _int(fields.get("tid"))
                if pid is not None and tid is not None:
                    cur[cpu] = (pid, tid)
            elif cls == "KER_CALL" and name == "CONNECT_ATTACH" and cpu in cur:
                src = cur[cpu]
                att = Attempt(tick=tick, cpu=cpu, src_pid=src[0], dst_pid=_int(fields.get("pid")), line=lineno)
                m.attempts.append(att)
                pending[src] = att
            elif cls == "KER_EXIT" and name == "CONNECT_ATTACH":
                att = pending.pop(cur.get(cpu, (-1, -1)), None)
                if att is None:
                    m.unmatched_exit += 1
                else:
                    att.exit_tick = tick
                    errno = _int(fields.get("errno"))
                    ret = _int(fields.get("ret_val"))
                    if errno not in (None, 0):
                        att.ok, att.errno = False, errno
                    elif ret is not None and ret < 0 and "coid" not in fields:
                        att.ok, att.errno = False, errno or -1
                    else:
                        att.ok = True
            continue
        if _HEADER_RE.match(text):
            m.lines_recognized += 1
            continue
        m.lines_unrecognized += 1
        if len(m.first_unrecognized) < 5:
            m.first_unrecognized.append((lineno, text[:100]))
    flush_open()
    m.tick_wraps = wraps
    return m


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


@dataclass
class EdgeStats:
    src: str
    dst: str
    attempts: int = 0
    ok: int = 0
    denied: int = 0  # errno == EPERM
    other_errors: int = 0
    unfinished: int = 0
    first_tick: int = 0
    last_tick: int = 0
    first_line: int = 0
    median_interval: float | None = None
    median_call_ticks: float | None = None
    max_call_ticks: int | None = None
    src_type: str | None = None
    dst_type: str | None = None
    policy: str = "unknown"  # permitted | not-granted | unknown


def _span(path: str, line: int, snippet: str = "") -> SourceSpan:
    return SourceSpan(file=path, line=line, col=1, snippet=snippet)


def type_map_from_ifs(ifs: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for c in getattr(ifs, "commands", []):
        if c.is_on and c.on_type and c.executable:
            out[PurePosixPath(c.executable).name] = c.on_type
    return out


def policy_connect_pairs(policy: Any) -> set[tuple[str, str]]:
    res = analyze_paths(policy)
    return {(e.src, e.dst) for e in res.review_edges if e.mechanism == "channel_connect"}


def analyze_trace(
    model: TraceModel,
    *,
    type_map: dict[str, str] | None = None,
    permitted: set[tuple[str, str]] | None = None,
    storm_threshold: int = 5,
    max_unrecognized_fraction: float = 0.05,
) -> dict[str, Any]:
    type_map = type_map or {}
    edges: dict[tuple[str, str], EdgeStats] = {}
    ticks: dict[tuple[str, str], list[int]] = defaultdict(list)
    calls: dict[tuple[str, str], list[int]] = defaultdict(list)
    for a in model.attempts:
        key = (model.name_of(a.src_pid), model.name_of(a.dst_pid))
        e = edges.setdefault(key, EdgeStats(src=key[0], dst=key[1], first_tick=a.tick, first_line=a.line))
        e.attempts += 1
        e.last_tick = a.tick
        ticks[key].append(a.tick)
        if a.ok is None:
            e.unfinished += 1
        elif a.ok:
            e.ok += 1
        elif a.errno == EPERM:
            e.denied += 1
        else:
            e.other_errors += 1
        if a.exit_tick is not None:
            calls[key].append(a.exit_tick - a.tick)
    findings: list[Finding] = []
    unmapped: set[str] = set()
    for key, e in sorted(edges.items()):
        ts = ticks[key]
        if len(ts) > 1:
            e.median_interval = statistics.median(b - a for a, b in zip(ts, ts[1:]))
        if calls[key]:
            e.median_call_ticks = statistics.median(calls[key])
            e.max_call_ticks = max(calls[key])
        e.src_type, e.dst_type = type_map.get(e.src), type_map.get(e.dst)
        if permitted is not None and e.src_type and e.dst_type:
            e.policy = "permitted" if (e.src_type, e.dst_type) in permitted else "not-granted"
        else:
            for n, t in ((e.src, e.src_type), (e.dst, e.dst_type)):
                if t is None:
                    unmapped.add(n)
        loc = _span(model.path, e.first_line)
        if e.policy == "not-granted" and e.ok:
            findings.append(Finding(
                "TRACE_UNEXPLAINED_SUCCESS", Severity.HIGH,
                f"{e.src} ({e.src_type}) connected to {e.dst} ({e.dst_type}) {e.ok} time(s) although the static policy has no "
                "channel-connect grant for that pair. Either the policy was not enforced during this trace or the analyzer's model is incomplete.",
                loc, "Confirm secpolpush ran before the first connection and the booted policy is the analyzed one.",
                {"src": e.src, "dst": e.dst, "ok": e.ok},
            ))
        if e.policy == "permitted" and e.denied:
            findings.append(Finding(
                "TRACE_UNEXPLAINED_DENIAL", Severity.MEDIUM,
                f"{e.src} ({e.src_type}) was refused (EPERM) {e.denied} time(s) connecting to {e.dst} ({e.dst_type}) although the static "
                "policy grants channel connect. Another rule or ability may be missing, or the analyzed policy is not the booted one.",
                loc, "Compare the booted policy hash with the analyzed policy; check for a missing attach or ability rule.",
                {"src": e.src, "dst": e.dst, "denied": e.denied},
            ))
        if e.denied >= storm_threshold:
            findings.append(Finding(
                "TRACE_DENIAL_STORM", Severity.MEDIUM,
                f"{e.src} was refused {e.denied} times connecting to {e.dst}"
                + (f" (median {e.median_interval:.0f} ticks apart)" if e.median_interval is not None else "")
                + ": a retry loop or probing.",
                loc, "Fix the caller's retry logic or grant the intended edge in the policy.", {"src": e.src, "dst": e.dst, "denied": e.denied},
            ))
    if not model.attempts:
        findings.append(Finding(
            "TRACE_NO_EVIDENCE", Severity.ERROR,
            "No CONNECT_ATTACH events were found. Empty evidence is not a PASS: the trace may lack the kernel-call class, or no IPC occurred.",
            _span(model.path, 1), "Trace the KER_CALL class and re-run traceprinter.", {},
        ))
    if unmapped and model.attempts:
        findings.append(Finding(
            "TRACE_UNMAPPED_PROCESS", Severity.INFO,
            "No policy type known for: " + ", ".join(sorted(unmapped)) + ". Edges involving them were not compared with the policy.",
            _span(model.path, 1), "Pass --ifs (on -T mapping) or --type-map NAME=TYPE.", {"processes": sorted(unmapped)},
        ))
    frac = model.lines_unrecognized / model.lines_total if model.lines_total else 0.0
    if frac > max_unrecognized_fraction or model.unmatched_enter or model.unmatched_exit:
        findings.append(Finding(
            "TRACE_PARSE_QUALITY", Severity.WARNING,
            f"Trace quality: {model.lines_unrecognized}/{model.lines_total} lines unrecognized, {model.unmatched_enter} ConnectAttach "
            f"call(s) without an exit, {model.unmatched_exit} exit(s) without a call. Events may have been lost; results are incomplete.",
            _span(model.path, model.first_unrecognized[0][0] if model.first_unrecognized else 1), "Re-capture with a larger trace buffer.",
            {"unrecognized": model.lines_unrecognized, "total": model.lines_total},
        ))
    return {
        "schema": TRACE_SCHEMA,
        "source": model.path,
        "stats": {
            "lines": model.lines_total, "recognized": model.lines_recognized, "unrecognized": model.lines_unrecognized,
            "processes": len(model.names), "connect_attempts": len(model.attempts),
            "unmatched_enter": model.unmatched_enter, "unmatched_exit": model.unmatched_exit, "tick_wraps": model.tick_wraps,
            "duration_ticks": (model.last_tick - model.first_tick) if model.first_tick is not None and model.last_tick is not None else 0,
        },
        "edges": [e.__dict__ for e in sorted(edges.values(), key=lambda x: (x.src, x.dst))],
        "findings": [f.to_dict() for f in findings],
        "scope": [
            "Derived from traceprinter text; process attribution uses the last THRUNNING on the calling CPU.",
            "Timing is in raw ticks unless --cycles-per-sec is supplied.",
            "No validation against a real QNX target is claimed for this parser; it is tested on documented line shapes and synthetic traces.",
        ],
    }


def format_report(rep: dict[str, Any], cycles_per_sec: float | None = None) -> str:
    s = rep["stats"]
    out = [
        f"secpol-audit trace  {rep['source']}",
        f"{s['lines']} lines ({s['unrecognized']} unrecognized), {s['processes']} processes, {s['connect_attempts']} ConnectAttach attempts, "
        f"{s['unmatched_enter']} unfinished, {s['tick_wraps']} tick wrap(s)",
        "",
    ]
    def t(v: float | None) -> str:
        if v is None:
            return "-"
        return f"{v / cycles_per_sec * 1e6:.1f}us" if cycles_per_sec else f"{v:.0f}t"
    for e in rep["edges"]:
        pol = {"permitted": "policy: permitted", "not-granted": "policy: NOT granted", "unknown": "policy: unmapped"}[e["policy"]]
        out.append(
            f"  {e['src']} -> {e['dst']}: {e['attempts']} attempts, ok={e['ok']} denied(EPERM)={e['denied']} other={e['other_errors']}  "
            f"[{pol}]  call p50={t(e['median_call_ticks'])} max={t(e['max_call_ticks'])} gap p50={t(e['median_interval'])}"
        )
    out.append("")
    if not rep["findings"]:
        out.append("No findings.")
    for f in rep["findings"]:
        out.append(f"{f['severity']:<8} {f['rule_id']}  {f['message']}")
    out.append("")
    out += ["Scope: " + x for x in rep["scope"]]
    return "\n".join(out) + "\n"


_FAIL = {Severity.CRITICAL.value, Severity.ERROR.value, Severity.HIGH.value, Severity.MEDIUM.value}


def register(sub: Any) -> None:
    p = sub.add_parser("trace", help="Correlate a traceprinter text trace with the static policy (IPC edges, denials, timing)")
    p.add_argument("trace", help="Text output of `traceprinter` (not the binary .kev)")
    p.add_argument("--secpol", help="Policy to compare observed connections against")
    p.add_argument("--ifs", help="Startup script; `on -T` lines map process names to types")
    p.add_argument("--type-map", action="append", default=[], metavar="NAME=TYPE", help="Explicit process-to-type mapping (repeatable)")
    p.add_argument("--storm-threshold", type=int, default=5, help="Denied attempts on one edge that count as a retry storm")
    p.add_argument("--cycles-per-sec", type=float, help="Convert ticks to time (value from the target's syspage)")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.set_defaults(func=_cmd_trace)


def _cmd_trace(args: Any) -> int:
    tp = Path(args.trace)
    if not tp.is_file():
        sys.stderr.write(f"ERROR: trace file not found: {tp}\n")
        return 2
    type_map: dict[str, str] = {}
    if args.ifs:
        type_map.update(type_map_from_ifs(parse_ifs_file(args.ifs)))
    for item in args.type_map:
        name, sep, typ = item.partition("=")
        if not sep or not name or not typ:
            sys.stderr.write(f"ERROR: --type-map expects NAME=TYPE, got {item!r}\n")
            return 2
        type_map[name] = typ
    permitted = policy_connect_pairs(parse_secpol_file(args.secpol)) if args.secpol else None
    with tp.open(encoding="utf-8", errors="replace") as fh:
        model = parse_traceprinter(fh, str(tp))
    rep = analyze_trace(model, type_map=type_map, permitted=permitted, storm_threshold=args.storm_threshold)
    sys.stdout.write(json.dumps(rep, indent=2, default=str) + "\n" if args.format == "json" else format_report(rep, args.cycles_per_sec))
    return 1 if any(f["severity"] in _FAIL for f in rep["findings"]) else 0
