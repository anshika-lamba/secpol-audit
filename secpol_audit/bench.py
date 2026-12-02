"""Differential benchmark and fuzz harness for the static analyzer (host only).

This module answers a narrow, checkable question: *does the analyzer agree with
an independent implementation of the same semantics?*  It does **not** touch a
QNX target and says nothing about runtime behaviour; the QEMU captures under
``evidence/`` remain the only target evidence in this repository.

Design
------
* A seeded generator builds random policies **from a ground-truth model**
  (types, privilege tokens, ``settypeid`` / ``derive_type`` /
  ``default_spawn_type`` edges, attribute-mediated edges, ``channel connect``
  edges) and renders them as ``.secpol`` text.
* The *oracle* works on the model (never on ``secpol_audit`` code):
  - escalating pairs by plain graph reachability,
  - a brute-force minimum-weight edge cut (exhaustive over edge subsets),
  - a regex-based reader for the rewritten policy, so the remediation result is
    re-checked without trusting ``parser_secpol``.
* The tool is compared on: pair-level precision/recall, remediation soundness,
  remediation optimality, collateral removals, preservation of unrelated rules,
  determinism, and global-mode coverage.
* A mutation fuzzer feeds corrupted ``.secpol``/``.ifs`` text to the parsers,
  analyzers and the CLI entry point and counts anything that is neither a clean
  result nor a structured ``ParseDiagnostic`` (those are "unhandled").

The edge cost model is the one published in ``remediate.EDGE_KIND_WEIGHTS``;
the oracle re-implements the *solver*, not the cost table.
"""

from __future__ import annotations

import contextlib
import io
import itertools
import json
import random
import re
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from secpol_audit.ir import ParseDiagnostic
from secpol_audit.parser_ifs import parse_ifs_text
from secpol_audit.parser_secpol import parse_secpol_text
from secpol_audit.paths import analyze_paths
from secpol_audit.remediate import EDGE_KIND_WEIGHTS, remediate_policy_text

BENCH_SCHEMA = "secpol-audit.bench/1"

# Privilege tokens the generator can attach to a type. They map 1:1 onto the
# default sink definition documented in ``paths.DEFAULT_PRIVILEGED_ABILITIES``.
ABILITY_TOKENS = ("mem_phys", "prot_exec", "mac_policy", "pathspace", "io")
ATTACH_TOKEN = "attach:/dev/can_ctrl"
ALL_TOKENS = ABILITY_TOKENS + (ATTACH_TOKEN,)

MAX_TYPES = 7  # keeps every simple path <= 6 hops, i.e. inside the tool's depth bound
MAX_BRUTE_EDGES = 14


# ---------------------------------------------------------------------------
# Ground-truth model
# ---------------------------------------------------------------------------


@dataclass
class Model:
    types: list[str]
    privs: dict[str, set[str]]
    settype: set[tuple[str, str]] = field(default_factory=set)
    attr_members: dict[str, list[str]] = field(default_factory=dict)
    attr_settype: list[tuple[str, str]] = field(default_factory=list)  # (attribute, target)
    dspawn: set[tuple[str, str]] = field(default_factory=set)
    derive: set[tuple[str, str]] = field(default_factory=set)
    channel: set[tuple[str, str]] = field(default_factory=set)

    def edges(self) -> dict[tuple[str, str], tuple[set[str], list[bool]]]:
        """pair -> (mechanisms, per-edge 'via attribute' flags)."""
        out: dict[tuple[str, str], tuple[set[str], list[bool]]] = {}

        def add(u: str, v: str, mech: str, via_attr: bool) -> None:
            if u == v:
                return
            mechs, flags = out.setdefault((u, v), (set(), []))
            mechs.add(mech)
            flags.append(via_attr)

        for u, v in self.settype:
            add(u, v, "settypeid", False)
        for attr, target in self.attr_settype:
            for member in self.attr_members.get(attr, []):
                add(member, target, "settypeid", True)
        for u, v in self.dspawn:
            add(u, v, "default_spawn_type", False)
        settype_pairs = set(self.settype) | {
            (m, t) for a, t in self.attr_settype for m in self.attr_members.get(a, [])
        }
        for u, v in self.derive:
            if (u, v) in settype_pairs:  # a derive_type without settypeid is dangling, not an edge
                add(u, v, "derive_type", False)
        return out


def pair_weight(mechs: set[str], flags: list[bool]) -> int:
    base = sum(EDGE_KIND_WEIGHTS.get(m, 10) for m in sorted(mechs))
    return base + (1 if flags and all(flags) else 0)


# ---------------------------------------------------------------------------
# Oracle
# ---------------------------------------------------------------------------


def _reach(adj: dict[str, set[str]], start: str) -> set[str]:
    seen = {start}
    stack = [start]
    while stack:
        cur = stack.pop()
        for nxt in adj.get(cur, ()):
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return seen


def escalating_pairs(types: Iterable[str], privs: dict[str, set[str]], pairs: Iterable[tuple[str, str]]) -> set[tuple[str, str]]:
    adj: dict[str, set[str]] = {}
    for u, v in pairs:
        adj.setdefault(u, set()).add(v)
    out: set[tuple[str, str]] = set()
    for u in types:
        for s in _reach(adj, u) - {u}:
            if privs.get(s, set()) - privs.get(u, set()):
                out.add((u, s))
    return out


def oracle_min_cut(model: Model, max_weight: int | None) -> tuple[int | None, list[tuple[str, str]]]:
    """Exhaustive minimum-weight cut. Returns (weight, pairs) or (None, []) if skipped.

    ``max_weight`` bounds the search (anything heavier cannot beat the tool).
    """
    edges = model.edges()
    pairs = sorted(edges)
    if len(pairs) > MAX_BRUTE_EDGES:
        return None, []
    weights = {p: pair_weight(*edges[p]) for p in pairs}
    bound = max_weight if max_weight is not None else sum(weights.values())
    min_edge = min(weights.values(), default=10)
    kmax = min(len(pairs), bound // max(min_edge, 1))
    best: tuple[int, tuple[tuple[str, str], ...]] | None = None
    for k in range(0, kmax + 1):
        for combo in itertools.combinations(pairs, k):
            w = sum(weights[p] for p in combo)
            if best is not None and w >= best[0]:
                continue
            if w > bound:
                continue
            remaining = [p for p in pairs if p not in combo]
            if not escalating_pairs(model.types, model.privs, remaining):
                best = (w, combo)
    if best is None:
        return None, []
    return best[0], list(best[1])


# ---------------------------------------------------------------------------
# Generator + renderer
# ---------------------------------------------------------------------------


def generate_model(rng: random.Random, max_types: int = MAX_TYPES, *, chain: bool = False) -> Model:
    if chain:
        return _generate_chain_model(rng, max_types)
    n = rng.randint(3, max_types)
    types = [f"t{i}_t" for i in range(n)]
    privs: dict[str, set[str]] = {t: set() for t in types}
    for t in types:
        if rng.random() < 0.45:
            for tok in rng.sample(ALL_TOKENS, rng.randint(1, 3)):
                privs[t].add(tok)
    m = Model(types=types, privs=privs)
    density = rng.choice((0.12, 0.18, 0.25))
    for u in types:
        for v in types:
            if u == v or rng.random() > density:
                continue
            kind = rng.random()
            if kind < 0.65:
                m.settype.add((u, v))
            elif kind < 0.85:
                m.dspawn.add((u, v))
            else:
                m.settype.add((u, v))
                m.derive.add((u, v))
    if n >= 4 and rng.random() < 0.35:
        members = rng.sample(types, rng.randint(2, min(3, n - 1)))
        m.attr_members["grp0"] = sorted(members)
        target = rng.choice([t for t in types if t not in members] or types)
        m.attr_settype.append(("grp0", target))
    for u in types:
        for v in types:
            if u != v and rng.random() < 0.15:
                m.channel.add((u, v))
    return m


def _generate_chain_model(rng: random.Random, max_types: int) -> Model:
    """A long settypeid line ending in a privileged sink, plus sparse noise edges.

    Deliberately exceeds the analyzer's display depth (6 hops) to prove that detection
    does not silently truncate.
    """
    n = rng.randint(8, max(8, max_types))
    names = [f"t{i}_t" for i in range(n)]
    order = names[:]
    rng.shuffle(order)
    privs: dict[str, set[str]] = {t: set() for t in names}
    privs[order[-1]] = set(rng.sample(ALL_TOKENS, rng.randint(1, 3)))
    m = Model(types=names, privs=privs)
    for a, b in zip(order, order[1:]):
        m.settype.add((a, b))
    for u in names:
        for v in names:
            if u != v and rng.random() < 0.03:
                m.settype.add((u, v))
            if u != v and rng.random() < 0.08:
                m.channel.add((u, v))
    return m


def render_secpol(m: Model, rng: random.Random | None = None) -> str:
    rng = rng or random.Random(0)
    lines = ["# generated by secpol_audit.bench (ground-truth model)"]
    member_of: dict[str, list[str]] = {}
    for attr, members in m.attr_members.items():
        lines.append(f"attribute {attr};")
        for mem in members:
            member_of.setdefault(mem, []).append(attr)
    for t in m.types:
        attrs = "".join(f", {a}" for a in member_of.get(t, []))
        lines.append(f"type {t}{attrs};")
    lines.append("")
    targets: dict[str, list[str]] = {}
    for u, v in sorted(m.settype):
        targets.setdefault(u, []).append(v)
    for t in m.types:
        want_nonroot = rng.random() < 0.5
        body: list[str] = []
        for tok in ABILITY_TOKENS:
            if tok in m.privs[t]:
                body.append("    mem_phys:0xfe000000-0xfe010000" if tok == "mem_phys" else f"    {tok}")
        tg = targets.get(t, [])
        if tg:
            if rng.random() < 0.5:
                body.append("    settypeid:" + ",".join(tg))
            else:
                body.extend(f"    settypeid:{x}" for x in tg)
        if ATTACH_TOKEN in m.privs[t]:
            lines.append(f"allow_attach {t} /dev/can_ctrl;")
        if want_nonroot and body:  # a bare modifier without an ability is invalid QNX policy
            body.insert(0, "    nonroot")
        if body:
            lines.append(f"allow {t} self:ability {{")
            lines.extend(body)
            lines.append("};")
    for attr, target in m.attr_settype:
        lines.append(f"allow {attr} self:ability {{\n    settypeid:{target}\n}};")
    for u, v in sorted(m.derive):
        lines.append(f"derive_type {u} sub {v};")
    for u, v in sorted(m.dspawn):
        lines.append(f"default_spawn_type {u} {v};")
    for u, v in sorted(m.channel):
        lines.append(f"allow {u} {v} : channel connect;")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Independent text reader (oracle side): rewritten policy -> edges, without parser_secpol
# ---------------------------------------------------------------------------

_BLOCK_RE = re.compile(
    r"allow\s+([A-Za-z0-9_]+)\s+self\s*:\s*ability\s*(?:\{(.*?)\}|([^{};]+?))\s*;", re.S
)
_DERIVE_RE = re.compile(r"^\s*derive_type\s+(\w+)\s+\w+\s+(\w+)\s*;", re.M)
_DSPAWN_RE = re.compile(r"^\s*default_spawn_type\s+(\w+)\s+(\w+)\s*;", re.M)
_CHAN_RE = re.compile(r"^\s*allow\s+(\w+)\s+(\w+)\s*:\s*channel\s+connect\s*;", re.M)
_TYPE_RE = re.compile(r"^\s*type\s+(\w+)((?:\s*,\s*\w+)*)\s*;", re.M)
_ATTACH_RE = re.compile(r"^\s*allow_attach\s+(\w+)\s+(\S+)\s*;", re.M)


def read_model_from_text(text: str) -> Model:
    clean = re.sub(r"#[^\n]*", "", text)
    types: list[str] = []
    attr_members: dict[str, list[str]] = {}
    for mt in _TYPE_RE.finditer(clean):
        types.append(mt.group(1))
        for a in re.findall(r"\w+", mt.group(2)):
            attr_members.setdefault(a, []).append(mt.group(1))
    privs: dict[str, set[str]] = {t: set() for t in types}
    m = Model(types=types, privs=privs, attr_members={a: sorted(v) for a, v in attr_members.items()})
    for owner, braced, bare in _BLOCK_RE.findall(clean):
        body = braced or bare  # the rewriter emits the brace-less single-ability form
        for tok in re.findall(r"[A-Za-z_][\w]*(?::[^\s]+)?", body):
            name, _, arg = tok.partition(":")
            if name in ABILITY_TOKENS and owner in privs:
                privs[owner].add(name)
            elif name == "settypeid":
                for tgt in filter(None, arg.split(",")):
                    if owner in privs:
                        m.settype.add((owner, tgt))
                    else:  # an attribute subject
                        m.attr_settype.append((owner, tgt))
    for t, path in _ATTACH_RE.findall(clean):
        if path == "/dev/can_ctrl" and t in privs:
            privs[t].add(ATTACH_TOKEN)
    m.derive = {(a, b) for a, b in _DERIVE_RE.findall(clean)}
    m.dspawn = {(a, b) for a, b in _DSPAWN_RE.findall(clean)}
    m.channel = {(a, b) for a, b in _CHAN_RE.findall(clean)}
    return m


# ---------------------------------------------------------------------------
# Tool-side adapters
# ---------------------------------------------------------------------------


def tool_pairs(text: str) -> tuple[set[tuple[str, str]], list[list[str]]]:
    policy = parse_secpol_text(text, "<bench>")
    per_source: set[tuple[str, str]] = set()
    for src in sorted(policy.types):
        res = analyze_paths(policy, from_type=src)
        per_source |= {(p.source, p.sink) for p in res.escalation_paths}
    glob = analyze_paths(policy)
    chains = [list(p.nodes) for p in glob.escalation_paths]
    return per_source, chains


def _covered(pair: tuple[str, str], chains: list[list[str]]) -> bool:
    u, s = pair
    for ch in chains:
        if u in ch and s in ch and ch.index(u) < ch.index(s):
            return True
    return False


# ---------------------------------------------------------------------------
# Case evaluation
# ---------------------------------------------------------------------------


@dataclass
class CaseResult:
    seed: int
    n_types: int
    n_pair_edges: int
    oracle_pairs: int
    tp: int
    fp: int
    fn: int
    uncovered_in_global: int
    remediated: bool
    sound: bool | None
    preserved: bool | None
    collateral_pairs: int | None
    tool_weight: int | None
    optimal_weight: int | None
    optimal: bool | None
    deterministic: bool
    detail: dict[str, Any] = field(default_factory=dict)


def shortest_hops(model: Model, pairs: Iterable[tuple[str, str]]) -> int:
    adj: dict[str, set[str]] = {}
    for u, v in model.edges():
        adj.setdefault(u, set()).add(v)
    deepest = 0
    for u, s in pairs:
        dist = {u: 0}
        frontier = [u]
        while frontier and s not in dist:
            nxt = []
            for cur in frontier:
                for w in adj.get(cur, ()):
                    if w not in dist:
                        dist[w] = dist[cur] + 1
                        nxt.append(w)
            frontier = nxt
        deepest = max(deepest, dist.get(s, 0))
    return deepest


def evaluate_case(seed: int, *, brute_force: bool = True, max_types: int = MAX_TYPES, chain: bool = False) -> CaseResult:
    rng = random.Random(seed)
    model = generate_model(rng, max_types, chain=chain)
    text = render_secpol(model, rng)
    edges = model.edges()
    truth = escalating_pairs(model.types, model.privs, edges)
    got, chains = tool_pairs(text)
    tp, fp, fn = len(truth & got), len(got - truth), len(truth - got)
    uncovered = sum(1 for p in truth if not _covered(p, chains))
    detail: dict[str, Any] = {"deepest_required_hops": shortest_hops(model, truth)}
    if fp:
        detail["false_positives"] = sorted(got - truth)
    if fn:
        detail["false_negatives"] = sorted(truth - got)

    # determinism
    r1 = remediate_policy_text(text, "<bench>")
    r2 = remediate_policy_text(text, "<bench>")
    deterministic = json.dumps(r1.to_dict(), sort_keys=True) == json.dumps(r2.to_dict(), sort_keys=True) and r1.fixed_text == r2.fixed_text

    sound = preserved = optimal = None
    collateral = tool_w = opt_w = None
    remediated = bool(truth)
    if truth:
        after = read_model_from_text(r1.fixed_text)
        after_edges = after.edges()
        remaining = escalating_pairs(after.types, after.privs, after_edges)
        sound = not remaining
        if remaining:
            detail["remaining_after_fix"] = sorted(remaining)
        preserved = (
            after.channel == model.channel
            and set(after.types) == set(model.types)
            and after.privs == model.privs
        )
        if not preserved:
            detail["preservation_diff"] = {
                "channel_lost": sorted(model.channel - after.channel),
                "channel_added": sorted(after.channel - model.channel),
                "priv_changed": sorted(t for t in model.types if after.privs.get(t) != model.privs[t]),
            }
        cut = {(c.source, c.target) for c in r1.cut_edges}
        removed = set(edges) - set(after_edges)
        collateral = len(removed - cut)
        if collateral:
            detail["collateral"] = sorted(removed - cut)
        tool_w = int(r1.total_cut_weight)
        if brute_force:
            opt_w, opt_set = oracle_min_cut(model, tool_w)
            if opt_w is not None:
                optimal = tool_w <= opt_w
                if not optimal:
                    detail["optimal_cut"] = opt_set
                    detail["tool_cut"] = sorted(cut)
            elif len(edges) <= MAX_BRUTE_EDGES:
                # no valid cut at or below the tool's weight was found by the oracle
                opt_w, optimal = None, None
    return CaseResult(
        seed=seed,
        n_types=len(model.types),
        n_pair_edges=len(edges),
        oracle_pairs=len(truth),
        tp=tp,
        fp=fp,
        fn=fn,
        uncovered_in_global=uncovered,
        remediated=remediated,
        sound=sound,
        preserved=preserved,
        collateral_pairs=collateral,
        tool_weight=tool_w,
        optimal_weight=opt_w,
        optimal=optimal,
        deterministic=deterministic,
        detail=detail,
    )


# ---------------------------------------------------------------------------
# Fuzzer
# ---------------------------------------------------------------------------

_VOCAB = [
    "{", "}", ";", ":", ",", "settypeid:", "allow", "type", "attribute", "self", "ability", "include ",
    "derive_type", "default_spawn_type", "gain_priv:", "\x00", "\ufffd", "\u202e", "/dev/", "#", "\\",
    "\"", "'", "*", "A" * 4096, "0x", "-", "mount_point", "range", "channel connect",
]


def mutate(text: str, rng: random.Random) -> str:
    if not text:
        return rng.choice(_VOCAB)
    s = text
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(8)
        if op == 0 and len(s) > 2:  # delete span
            a = rng.randrange(len(s)); b = min(len(s), a + rng.randint(1, 40)); s = s[:a] + s[b:]
        elif op == 1:  # insert vocab
            a = rng.randrange(len(s) + 1); s = s[:a] + rng.choice(_VOCAB) + s[a:]
        elif op == 2:  # truncate
            s = s[: rng.randrange(len(s) + 1)]
        elif op == 3:  # duplicate a line
            ls = s.splitlines(keepends=True)
            if ls:
                i = rng.randrange(len(ls)); ls.insert(i, ls[i]); s = "".join(ls)
        elif op == 4:  # swap two lines
            ls = s.splitlines(keepends=True)
            if len(ls) > 1:
                i, j = rng.sample(range(len(ls)), 2); ls[i], ls[j] = ls[j], ls[i]; s = "".join(ls)
        elif op == 5:  # flip a char
            a = rng.randrange(len(s)); s = s[:a] + chr(rng.randrange(32, 0x250)) + s[a + 1 :]
        elif op == 6:  # replace identifier
            ids = re.findall(r"[A-Za-z_]\w*", s)
            if ids:
                old = rng.choice(ids); s = s.replace(old, rng.choice(ids + ["self", "default"]), 1)
        else:  # nested braces
            a = rng.randrange(len(s) + 1); s = s[:a] + "{" * rng.randint(1, 200) + s[a:]
    return s


@dataclass
class FuzzOutcome:
    accepted: int = 0
    diagnostics: int = 0
    unhandled: list[dict[str, str]] = field(default_factory=list)
    slowest_s: float = 0.0
    total: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "accepted": self.accepted,
            "structured_diagnostic": self.diagnostics,
            "unhandled": len(self.unhandled),
            "unhandled_samples": self.unhandled[:5],
            "slowest_case_seconds": round(self.slowest_s, 4),
        }


def _fuzz_one(kind: str, text: str, out: FuzzOutcome) -> None:
    t0 = time.perf_counter()
    out.total += 1
    try:
        if kind == "secpol":
            pol = parse_secpol_text(text, "<fuzz>")
            analyze_paths(pol)
            remediate_policy_text(text, "<fuzz>")
        else:
            parse_ifs_text(text, "<fuzz>")
        out.accepted += 1
    except ParseDiagnostic:
        out.diagnostics += 1
    except RecursionError as exc:  # unbounded nesting must be a diagnostic, not a crash
        out.unhandled.append({"kind": kind, "exc": "RecursionError", "msg": str(exc)[:120], "input": text[:160]})
    except Exception as exc:  # noqa: BLE001 - the whole point is to catch everything
        out.unhandled.append({"kind": kind, "exc": type(exc).__name__, "msg": str(exc)[:120], "input": text[:160]})
    out.slowest_s = max(out.slowest_s, time.perf_counter() - t0)


def _fuzz_cli_one(argv_builder: Any, text: str, out: FuzzOutcome) -> None:
    """Drive the real CLI entry point; exit code must be 0, 1 or 2 and never an exception."""
    from secpol_audit import cli

    out.total += 1
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "fuzz.secpol"
        p.write_bytes(text.encode("utf-8", "surrogatepass") if text else b"")
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = cli.main(argv_builder(str(p)))
            if code in (0, 1, 2):
                out.accepted += 1 if code in (0, 1) else 0
                out.diagnostics += 1 if code == 2 else 0
            else:
                out.unhandled.append({"kind": "cli", "exc": "BadExitCode", "msg": str(code), "input": text[:160]})
        except SystemExit as exc:
            out.diagnostics += 1 if exc.code == 2 else 0
            if exc.code not in (0, 1, 2):
                out.unhandled.append({"kind": "cli", "exc": "SystemExit", "msg": str(exc.code), "input": text[:160]})
        except BaseException as exc:  # noqa: BLE001
            out.unhandled.append({"kind": "cli", "exc": type(exc).__name__, "msg": str(exc)[:120], "input": text[:160]})
    out.slowest_s = max(out.slowest_s, time.perf_counter() - t0)


def run_fuzz(seed: int, rounds: int, corpus_secpol: list[str], corpus_ifs: list[str], *, cli_rounds: int = 0) -> dict[str, Any]:
    rng = random.Random(seed ^ 0x5EC9017)
    sp, ifs, cl = FuzzOutcome(), FuzzOutcome(), FuzzOutcome()
    for i in range(rounds):
        if corpus_secpol:
            _fuzz_one("secpol", mutate(rng.choice(corpus_secpol), rng), sp)
        if corpus_ifs:
            _fuzz_one("ifs", mutate(rng.choice(corpus_ifs), rng), ifs)
    for i in range(cli_rounds):
        if corpus_secpol:
            txt = mutate(rng.choice(corpus_secpol), rng)
            cmd = ("check", "paths", "fix")[i % 3]
            _fuzz_cli_one(lambda p, c=cmd: [c, p] + (["--no-secpolcompile"] if c == "check" else []), txt, cl)
    return {"secpol": sp.to_dict(), "ifs": ifs.to_dict(), "cli": cl.to_dict()}


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------


def run_benchmark(
    *,
    seed: int = 1,
    cases: int = 300,
    fuzz_rounds: int = 1500,
    cli_rounds: int = 150,
    corpus_dir: Path | None = None,
    brute_force: bool = True,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    results = [evaluate_case(seed * 1_000_003 + i, brute_force=brute_force) for i in range(cases)]
    stress_cases = max(10, cases // 10)
    stress = [
        evaluate_case(seed * 7_000_001 + i, brute_force=False, max_types=13, chain=True)
        for i in range(stress_cases)
    ]
    results = results + stress
    tp = sum(r.tp for r in results); fp = sum(r.fp for r in results); fn = sum(r.fn for r in results)
    rem = [r for r in results if r.remediated]
    sound = [r for r in rem if r.sound is not None]
    pres = [r for r in rem if r.preserved is not None]
    opt = [r for r in rem if r.optimal is not None]
    subopt = [r for r in opt if not r.optimal]
    gaps = [r.tool_weight - r.optimal_weight for r in subopt if r.tool_weight is not None and r.optimal_weight is not None]

    secpol_corpus: list[str] = [render_secpol(generate_model(random.Random(seed + k))) for k in range(8)]
    ifs_corpus: list[str] = []
    if corpus_dir is not None and corpus_dir.exists():
        secpol_corpus += [p.read_text(errors="replace") for p in sorted(corpus_dir.rglob("*.secpol"))][:40]
        ifs_corpus += [p.read_text(errors="replace") for p in sorted(corpus_dir.rglob("*.ifs*"))][:40]
        ifs_corpus += [p.read_text(errors="replace") for p in sorted(corpus_dir.rglob("*.build"))][:20]
    fuzz = run_fuzz(seed, fuzz_rounds, secpol_corpus, ifs_corpus, cli_rounds=cli_rounds)

    failures = [
        {"seed": r.seed, **r.detail} for r in results
        if r.fp or r.fn or r.sound is False or r.preserved is False or not r.deterministic
    ]
    report: dict[str, Any] = {
        "schema": BENCH_SCHEMA,
        "scope": "host-side differential test against an independent oracle; no QNX target involved",
        "seed": seed,
        "cases": cases,
        "deep_chain_stress_cases": stress_cases,
        "deepest_required_hops": max((r.detail.get("deepest_required_hops", 0) for r in results), default=0),
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "detection": {
            "oracle_escalating_pairs": sum(r.oracle_pairs for r in results),
            "true_positive": tp, "false_positive": fp, "false_negative": fn,
            "precision": round(tp / (tp + fp), 6) if tp + fp else 1.0,
            "recall": round(tp / (tp + fn), 6) if tp + fn else 1.0,
            "global_mode_uncovered_pairs": sum(r.uncovered_in_global for r in results),
        },
        "remediation": {
            "policies_with_escalation": len(rem),
            "sound_after_rewrite": sum(1 for r in sound if r.sound),
            "unsound": sum(1 for r in sound if r.sound is False),
            "unrelated_rules_preserved": sum(1 for r in pres if r.preserved),
            "preservation_violations": sum(1 for r in pres if r.preserved is False),
            "policies_with_collateral_removal": sum(1 for r in rem if r.collateral_pairs),
            "collateral_pairs_total": sum(r.collateral_pairs or 0 for r in rem),
            "optimality_checked": len(opt),
            "optimal": sum(1 for r in opt if r.optimal),
            "suboptimal": len(subopt),
            "max_weight_gap": max(gaps) if gaps else 0,
            "suboptimal_seeds": [r.seed for r in subopt][:20],
        },
        "determinism": {"nondeterministic": sum(1 for r in results if not r.deterministic)},
        "fuzz": fuzz,
        "failures": failures[:25],
        "verdict": "PASS" if not failures and all(v["unhandled"] == 0 for v in fuzz.values()) else "FAIL",
        "limits": [
            "Generated policies use the documented dialect subset; real policies may use constructs the generator never emits.",
            "The oracle shares the published edge-cost table (remediate.EDGE_KIND_WEIGHTS) but not the solver or the parser.",
            "Optimality is verified exhaustively only for policies with <= 14 distinct escalation pair-edges.",
            "Agreement with the oracle is evidence of internal consistency, not of agreement with QNX; target behaviour is established only by evidence/.",
        ],
    }
    return report


def format_report(rep: dict[str, Any]) -> str:
    d, r, f = rep["detection"], rep["remediation"], rep["fuzz"]
    lines = [
        f"secpol-audit bench  seed={rep['seed']}  cases={rep['cases']}+{rep['deep_chain_stress_cases']} deep-chain  "
        f"(deepest required chain: {rep['deepest_required_hops']} hops; {rep['elapsed_seconds']}s)",
        "",
        f"detection     precision={d['precision']:.4f} recall={d['recall']:.4f}  "
        f"(TP={d['true_positive']} FP={d['false_positive']} FN={d['false_negative']}; pairs={d['oracle_escalating_pairs']})",
        f"remediation   sound={r['sound_after_rewrite']}/{r['policies_with_escalation']}  "
        f"preserved={r['unrelated_rules_preserved']}/{r['policies_with_escalation']}  "
        f"collateral={r['policies_with_collateral_removal']}",
        f"optimality    optimal={r['optimal']}/{r['optimality_checked']}  suboptimal={r['suboptimal']}  max_gap={r['max_weight_gap']}",
        f"determinism   nondeterministic={rep['determinism']['nondeterministic']}",
        f"fuzz.secpol   {f['secpol']['total']} inputs: accepted={f['secpol']['accepted']} diag={f['secpol']['structured_diagnostic']} UNHANDLED={f['secpol']['unhandled']}",
        f"fuzz.ifs      {f['ifs']['total']} inputs: accepted={f['ifs']['accepted']} diag={f['ifs']['structured_diagnostic']} UNHANDLED={f['ifs']['unhandled']}",
        f"fuzz.cli      {f['cli']['total']} runs:   ok={f['cli']['accepted']} exit2={f['cli']['structured_diagnostic']} UNHANDLED={f['cli']['unhandled']}",
        "",
        f"VERDICT: {rep['verdict']}",
        "Scope: host-side oracle comparison only; see docs/BENCHMARK.md for limits.",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def register(sub: Any) -> None:
    p = sub.add_parser(
        "bench",
        help="Differential benchmark + fuzz: compare the analyzer with an independent oracle (host only)",
    )
    p.add_argument("--seed", type=int, default=1, help="Master seed (reports are reproducible)")
    p.add_argument("--cases", type=int, default=300, help="Random policies to generate")
    p.add_argument("--fuzz-rounds", type=int, default=1500, help="Mutated parser inputs per language")
    p.add_argument("--cli-rounds", type=int, default=150, help="Mutated inputs driven through the real CLI")
    p.add_argument("--corpus-dir", help="Seed corpus for the fuzzer (default: ./examples if present)")
    p.add_argument("--no-brute-force", action="store_true", help="Skip exhaustive min-cut optimality check")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--output", "-o", help="Write the report to a file instead of stdout")
    p.set_defaults(func=_cmd_bench)


def _cmd_bench(args: Any) -> int:
    corpus = Path(args.corpus_dir) if args.corpus_dir else Path("examples")
    rep = run_benchmark(
        seed=args.seed,
        cases=args.cases,
        fuzz_rounds=args.fuzz_rounds,
        cli_rounds=args.cli_rounds,
        corpus_dir=corpus if corpus.exists() else None,
        brute_force=not args.no_brute_force,
    )
    out = json.dumps(rep, indent=2, sort_keys=True) + "\n" if args.format == "json" else format_report(rep)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    return 0 if rep["verdict"] == "PASS" else 1
