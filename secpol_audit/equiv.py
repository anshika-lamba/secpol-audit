"""Analysis-level equivalence of two ``.secpol`` policies.

Two policies are *analysis-equivalent* when they declare the same types and grant the
same permission atoms: escalation edges, review-only edges, abilities and attach rules.
The comparison is on what the analyzer models, **not** on QNX kernel semantics, and it
deliberately ignores comments, whitespace and rule layout.

Its main use is evidence hygiene: a booted policy and a tool-generated policy may differ
textually (or semantically). ``compare_policies`` states exactly how.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from secpol_audit.parser_secpol import parse_secpol_text
from secpol_audit.paths import analyze_paths, collect_type_abilities, collect_type_attaches

Atom = tuple[str, ...]


def permission_atoms(text: str, name: str = "<policy>") -> tuple[set[str], set[Atom]]:
    pol = parse_secpol_text(text, name)
    res = analyze_paths(pol)
    atoms: set[Atom] = set()
    for e in res.escalation_edges:
        atoms.add(("escalation", e.src, e.dst, e.mechanism))
    for e in res.review_edges:
        atoms.add(("review", e.src, e.dst, e.mechanism))
    for t, specs in collect_type_abilities(pol).items():
        for spec, _ in specs:
            atoms.add(("ability", t, spec.canonical()))
    for t, attaches in collect_type_attaches(pol).items():
        for ftype, path, _raw, _ct in attaches:
            atoms.add(("attach", t, str(ftype), path))
    return set(pol.types), atoms


def _fmt(atom: Atom) -> str:
    kind = atom[0]
    if kind in ("escalation", "review"):
        return f"{kind}: {atom[1]} -> {atom[2]} ({atom[3]})"
    if kind == "ability":
        return f"ability: {atom[1]} {atom[2]}"
    return f"attach: {atom[1]} {atom[3]}"


def compare_policies(a_text: str, b_text: str, a_name: str = "A", b_name: str = "B") -> dict[str, Any]:
    a_types, a_atoms = permission_atoms(a_text, a_name)
    b_types, b_atoms = permission_atoms(b_text, b_name)
    only_a = sorted(a_atoms - b_atoms)
    only_b = sorted(b_atoms - a_atoms)
    if a_types == b_types and not only_a and not only_b:
        relation = "equivalent"
    elif a_types == b_types and only_a and not only_b:
        relation = "a_grants_more"
    elif a_types == b_types and only_b and not only_a:
        relation = "b_grants_more"
    else:
        relation = "incomparable"
    return {
        "a": a_name,
        "b": b_name,
        "equivalent": relation == "equivalent",
        "relation": relation,
        "types_only_in_a": sorted(a_types - b_types),
        "types_only_in_b": sorted(b_types - a_types),
        "only_in_a": [_fmt(x) for x in only_a],
        "only_in_b": [_fmt(x) for x in only_b],
        "scope": "analyzer-modelled permission atoms; not QNX kernel semantics",
    }


def format_comparison(c: dict[str, Any]) -> str:
    lines = [f"secpol-audit equiv: {c['a']}  vs  {c['b']}", f"Relation: {c['relation']}"]
    for key, label in (("types_only_in_a", "types only in A"), ("types_only_in_b", "types only in B"),
                       ("only_in_a", "granted only by A"), ("only_in_b", "granted only by B")):
        for item in c[key]:
            lines.append(f"  {label}: {item}")
    if c["equivalent"]:
        lines.append("Result: ANALYSIS-EQUIVALENT (same types, same modelled permissions)")
    else:
        lines.append("Result: DIFFERENT (see above); the two policies are not interchangeable as evidence")
    lines.append(f"Scope: {c['scope']}")
    return "\n".join(lines) + "\n"


def register(sub: Any) -> None:
    p = sub.add_parser("equiv", help="Compare two .secpol policies by the permissions they grant (not by text)")
    p.add_argument("a", help="First policy")
    p.add_argument("b", help="Second policy")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.set_defaults(func=_cmd_equiv)


def _cmd_equiv(args: Any) -> int:
    ta, tb = Path(args.a), Path(args.b)
    for p in (ta, tb):
        if not p.is_file():
            sys.stderr.write(f"ERROR: policy file not found: {p}\n")
            return 2
    c = compare_policies(ta.read_text(encoding="utf-8"), tb.read_text(encoding="utf-8"), str(ta), str(tb))
    sys.stdout.write(json.dumps(c, indent=2) + "\n" if args.format == "json" else format_comparison(c))
    return 0 if c["equivalent"] else 1
