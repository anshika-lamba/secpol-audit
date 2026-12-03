"""``secpol-audit explain``: grounded, validated explanations of findings.

Design rule: **the model may only cite facts the deterministic analyzer produced.**

* ``build_facts`` freezes the analysis into ID-addressed facts (``F1`` findings, ``P1`` paths,
  ``C1`` cut edges).  The explainer never sees the raw policy and cannot change a finding.
* Providers return explanations as JSON.  ``validate_item`` rejects anything that cites an
  unknown ID, names a type/path/number that is not in the facts, or claims something was
  verified/exploited on a target.  A rejected item is replaced by the deterministic
  template, and the output says so.
* ``template`` (default) needs no network and no key.  ``anthropic`` calls the Messages API
  through the standard library; responses are cached so a run can be replayed offline.

Explanations are advisory text.  They never alter findings, severities or exit codes.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from secpol_audit.checks import run_all_checks
from secpol_audit.ir import Finding
from secpol_audit.parser_ifs import parse_ifs_file
from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.remediate import remediate_policy_text

FACTS_SCHEMA = "secpol-audit.explain-facts/1"
DEFAULT_MODEL = os.environ.get("SECPOL_AUDIT_MODEL", "claude-sonnet-5-5")
API_URL = "https://api.anthropic.com/v1/messages"
MAX_FIELD_CHARS = 700

SYSTEM_PROMPT = (
    "You explain static-analysis findings about QNX Neutrino 8.0 security policies to an embedded "
    "engineer. Use ONLY the JSON facts you are given. Do not invent type names, file paths, "
    "addresses, numbers or runtime outcomes. Never state that anything was exploited, verified or "
    "confirmed on a target: the facts come from static analysis. Cite the fact IDs you rely on. "
    'Reply with one JSON object and nothing else: {"explanations":[{"finding":"F1","summary":"...",'
    '"why_it_matters":"...","suggested_action":"...","cites":["F1","P1"]}]}.'
)

_OVERCLAIM = re.compile(
    r"\b(?:is|was|been|were|are)\s+(?:verified|confirmed|proven|exploited)\b"
    r"|\bproven exploitable\b|\bguarantee[sd]?\b|\bcannot be exploited\b|\bno risk\b|\bis secure\b",
    re.I,
)
_TYPE_TOKEN = re.compile(r"\b[a-z][a-z0-9_]*_t\b")
_PATH_TOKEN = re.compile(r"/(?:dev|proc|tmp|system)[\w./\-*]*")
_NUM_TOKEN = re.compile(r"\b0x[0-9a-fA-F]+\b|\b\d{3,}\b")


class ExplainError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Facts
# ---------------------------------------------------------------------------


def _loc(f: Finding) -> str:
    return f.span.format_loc() if f.span else "-"


def build_facts(
    findings: list[Finding], path_result: Any, cut_edges: list[Any], types: list[str],
    *, remediation_verified: bool | None = None, remediation_after_chains: int | None = None,
) -> dict[str, Any]:
    facts: dict[str, Any] = {
        "schema": FACTS_SCHEMA, "findings": {}, "paths": {}, "cuts": {}, "types": sorted(types),
        "remediation": {
            "verification": "candidate_output_zero_escalation" if remediation_verified is True
            else "candidate_output_incomplete" if remediation_verified is False else "not_evaluated",
            "after_escalation_chains": remediation_after_chains,
            "scope": "proposed_in_memory_rewrite",
            "applied_to_source": False,
            "cut_edges_are_recommendations": True,
        },
    }
    for i, f in enumerate(findings, 1):
        facts["findings"][f"F{i}"] = {
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "message": f.message,
            "location": _loc(f),
            "remediation": f.remediation,
            "metadata": json.loads(json.dumps(f.metadata, default=str)),
        }
    for i, p in enumerate(path_result.escalation_paths if path_result else [], 1):
        facts["paths"][f"P{i}"] = {
            "chain": p.chain_str(),
            "nodes": list(p.nodes),
            "hops": p.hops,
            "gains": list(p.sink_reasons),
            "mechanisms": [e.mechanism for e in p.edges],
            "edge_locations": [e.span.format_loc() for e in p.edges],
        }
    for i, c in enumerate(cut_edges, 1):
        facts["cuts"][f"C{i}"] = {"source": c.source, "target": c.target, "weight": c.weight, "kinds": list(c.kinds), "status": "proposed_min_cut"}
    return facts


def _facts_text(facts: dict[str, Any]) -> str:
    return json.dumps(facts, sort_keys=True, default=str)


def allowed_ids(facts: dict[str, Any]) -> set[str]:
    return set(facts["findings"]) | set(facts["paths"]) | set(facts["cuts"])


# ---------------------------------------------------------------------------
# Validation (the whole point)
# ---------------------------------------------------------------------------


def validate_item(item: Any, facts: dict[str, Any]) -> list[str]:
    """Return reasons the item is not acceptable (empty list == grounded)."""
    reasons: list[str] = []
    if not isinstance(item, dict):
        return ["item is not an object"]
    for key in ("finding", "summary", "why_it_matters", "suggested_action"):
        v = item.get(key)
        if not isinstance(v, str) or not v.strip():
            reasons.append(f"missing or empty field {key!r}")
        elif len(v) > MAX_FIELD_CHARS:
            reasons.append(f"field {key!r} exceeds {MAX_FIELD_CHARS} characters")
    cites = item.get("cites")
    if not isinstance(cites, list) or not cites or not all(isinstance(c, str) for c in cites):
        reasons.append("cites must be a non-empty list of fact IDs")
        cites = []
    if reasons:
        return reasons
    ids = allowed_ids(facts)
    if item["finding"] not in facts["findings"]:
        reasons.append(f"unknown finding ID {item['finding']!r}")
    unknown = [c for c in cites if c not in ids]
    if unknown:
        reasons.append("cites unknown fact ID(s): " + ", ".join(sorted(set(unknown))))
    if item["finding"] not in cites:
        reasons.append("must cite its own finding ID")
    text = " ".join(item[k] for k in ("summary", "why_it_matters", "suggested_action"))
    corpus = _facts_text(facts)
    known_types = set(facts["types"]) | set(_TYPE_TOKEN.findall(corpus))
    for tok in sorted(set(_TYPE_TOKEN.findall(text))):
        if tok not in known_types:
            reasons.append(f"names unknown type {tok!r}")
    for tok in sorted(set(_PATH_TOKEN.findall(text))):
        if tok.rstrip(".,;:") not in corpus:
            reasons.append(f"names path {tok!r} that is not in the facts")
    for tok in sorted(set(_NUM_TOKEN.findall(text))):
        if tok not in corpus:
            reasons.append(f"states number {tok!r} that is not in the facts")
    m = _OVERCLAIM.search(text)
    if m:
        reasons.append(f"overclaims runtime/security certainty: {m.group(0)!r}")
    return reasons


# ---------------------------------------------------------------------------
# Deterministic template provider
# ---------------------------------------------------------------------------


def _first_path_for(facts: dict[str, Any], f: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    meta = f.get("metadata", {})
    for pid, p in facts["paths"].items():
        if meta.get("nodes") and list(meta["nodes"]) == p["nodes"]:
            return pid, p
    return None, None


def template_item(fid: str, facts: dict[str, Any]) -> dict[str, Any]:
    f = facts["findings"][fid]
    rule = f["rule_id"]
    cites = [fid]
    meta = f.get("metadata", {})
    if rule == "ESCALATION_CHAIN":
        pid, p = _first_path_for(facts, f)
        if p:
            cites.append(pid)
            cuts = [c for c in facts["cuts"].items() if c[1]["source"] in p["nodes"] and c[1]["target"] in p["nodes"]]
            cites += [cid for cid, _ in cuts]
            summary = f"{p['nodes'][0]} can reach {p['nodes'][-1]} in {p['hops']} type transition(s): {p['chain']}."
            why = (
                "Every hop is allowed by its own rule, so a per-rule review looks fine; the combination lets the first "
                f"type end up with: {'; '.join(p['gains'])}. Static analysis only: no run on a target is implied."
            )
            action = (
                "Remove one transition on the chain. The minimum-weight cut computed for this policy is "
                + ", ".join(f"{c['source']} -> {c['target']} (weight {c['weight']})" for _, c in cuts)
                + "."
                if cuts
                else "Remove an unneeded settypeid/default_spawn_type transition along the chain."
            )
            return {"finding": fid, "summary": summary, "why_it_matters": why, "suggested_action": action, "cites": cites}
    if rule == "UNTYPED_IFS_SERVICE":
        return _generic(fid, f, cites, "A service starts without a security type, so it is not confined by the policy once enforcement is active.")
    if rule == "PRE_SECPOLPUSH_LAUNCH":
        return _generic(fid, f, cites, "A process launched before secpolpush runs before the policy is in force, so it is not confined by it.")
    if rule == "UNDEFINED_IFS_TYPE":
        return _generic(fid, f, cites, "The startup script names a type the policy never declares, which typically means a typo and an unconfined or failing service.")
    if rule == "UNRESTRICTED_SETTYPEID":
        return _generic(fid, f, cites, "settypeid without a target list allows a transition into any declared type, which makes every privileged type reachable.")
    return _generic(fid, f, cites, "")


def _generic(fid: str, f: dict[str, Any], cites: list[str], why: str) -> dict[str, Any]:
    return {
        "finding": fid,
        "summary": f"{f['rule_id']} at {f['location']}: {f['message']}",
        "why_it_matters": why or f"Reported by the {f['rule_id']} check with severity {f['severity']}; see the message for the exact condition.",
        "suggested_action": f["remediation"] or "Review the rule at the reported location.",
        "cites": cites,
    }


class TemplateProvider:
    name = "template"

    def explain(self, facts: dict[str, Any], ids: list[str]) -> str:
        return json.dumps({"explanations": [template_item(i, facts) for i in ids]})


# ---------------------------------------------------------------------------
# Anthropic provider (stdlib only) + cache
# ---------------------------------------------------------------------------

Transport = Callable[[str, dict[str, str], bytes], bytes]


def _urllib_transport(url: str, headers: dict[str, str], body: bytes) -> bytes:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 - fixed https URL
            return resp.read()
    except urllib.error.HTTPError as exc:
        raise ExplainError(f"Anthropic API returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ExplainError(f"Anthropic API unreachable: {exc}") from exc


def build_user_prompt(facts: dict[str, Any], ids: list[str]) -> str:
    return json.dumps({"explain": ids, "facts": facts}, sort_keys=True, default=str, indent=1)


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, model: str, api_key: str | None, transport: Transport | None = None) -> None:
        self.model = model
        self.api_key = api_key
        self.transport = transport or _urllib_transport

    def explain(self, facts: dict[str, Any], ids: list[str]) -> str:
        if not self.api_key:
            raise ExplainError("ANTHROPIC_API_KEY is not set")
        body = json.dumps(
            {
                "model": self.model,
                "max_tokens": 1800,
                "system": SYSTEM_PROMPT,
                "messages": [{"role": "user", "content": build_user_prompt(facts, ids)}],
            }
        ).encode()
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
        raw = self.transport(API_URL, headers, body)
        try:
            doc = json.loads(raw)
            return "".join(b.get("text", "") for b in doc["content"] if b.get("type") == "text")
        except (ValueError, KeyError, TypeError) as exc:
            raise ExplainError(f"unexpected API response shape: {exc}") from exc


class Cache:
    def __init__(self, directory: Path | None) -> None:
        self.dir = directory

    @staticmethod
    def key(provider: str, model: str, facts: dict[str, Any], ids: list[str]) -> str:
        blob = json.dumps({"p": provider, "m": model, "s": SYSTEM_PROMPT, "u": build_user_prompt(facts, ids)}, sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()

    def get(self, key: str) -> str | None:
        if self.dir is None:
            return None
        p = self.dir / f"{key}.json"
        return json.loads(p.read_text(encoding="utf-8"))["raw"] if p.is_file() else None

    def put(self, key: str, raw: str, meta: dict[str, Any]) -> None:
        if self.dir is None:
            return
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / f"{key}.json").write_text(json.dumps({"raw": raw, **meta}, indent=1), encoding="utf-8")


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def _parse_items(raw: str) -> list[Any]:
    text = raw.strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise ExplainError(f"model output is not valid JSON: {exc}") from exc
    items = doc.get("explanations") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        raise ExplainError("model output lacks an 'explanations' list")
    return items


def explain_findings(
    facts: dict[str, Any],
    ids: list[str],
    provider: Any,
    *,
    cache: Cache | None = None,
    offline: bool = False,
    model: str = "",
) -> list[dict[str, Any]]:
    """Return one result per requested finding; every result is validated or templated."""
    results: dict[str, dict[str, Any]] = {}
    source = provider.name
    raw: str | None = None
    note = ""
    cache = cache or Cache(None)
    if provider.name == "template":
        raw = provider.explain(facts, ids)
    else:
        key = Cache.key(provider.name, model, facts, ids)
        raw = cache.get(key)
        if raw is not None:
            source = "cache"
        elif offline:
            note = "offline and not cached"
        else:
            try:
                raw = provider.explain(facts, ids)
                cache.put(key, raw, {"provider": provider.name, "model": model})
            except ExplainError as exc:
                note = str(exc)
    if raw is not None:
        try:
            for item in _parse_items(raw):
                reasons = validate_item(item, facts)
                fid = item.get("finding") if isinstance(item, dict) else None
                if fid in ids and fid not in results:
                    if reasons:
                        results[fid] = {"_rejected": reasons}
                    else:
                        results[fid] = {**item, "source": source, "grounded": True}
        except ExplainError as exc:
            note = str(exc)
    out: list[dict[str, Any]] = []
    for fid in ids:
        r = results.get(fid)
        if r and "_rejected" not in r:
            out.append(r)
            continue
        fb = template_item(fid, facts)
        assert not validate_item(fb, facts), f"template explanation for {fid} failed its own validation"
        why = "; ".join(r["_rejected"]) if r else (note or "no explanation returned")
        out.append({**fb, "source": "template", "grounded": True, "fallback_reason": why if provider.name != "template" else None})
    return out


def format_results(facts: dict[str, Any], results: list[dict[str, Any]]) -> str:
    lines: list[str] = []
    for r in results:
        f = facts["findings"][r["finding"]]
        lines.append(f"{r['finding']} {f['severity']} {f['rule_id']}  {f['location']}")
        lines.append(f"  What:   {r['summary']}")
        lines.append(f"  Why:    {r['why_it_matters']}")
        lines.append(f"  Action: {r['suggested_action']}")
        src = r["source"] + (f" (model output rejected: {r['fallback_reason']})" if r.get("fallback_reason") else "")
        lines.append(f"  Grounded in: {', '.join(r['cites'])}   [source: {src}]")
        lines.append("")
    lines.append("Explanations are advisory and derived from static analysis only; findings and exit codes are unaffected.")
    return "\n".join(lines) + "\n"


def register(sub: Any) -> None:
    p = sub.add_parser("explain", help="Explain findings in plain language; model output is validated against the analysis facts")
    p.add_argument("secpol", help="Path to QNX 8.0 .secpol policy file")
    p.add_argument("--ifs", help="Optional matching build.ifs")
    p.add_argument("--provider", choices=("template", "anthropic"), default="template")
    p.add_argument("--model", default=DEFAULT_MODEL, help="Model for --provider anthropic")
    p.add_argument("--cache-dir", help="Directory for cached model responses (enables offline replay)")
    p.add_argument("--offline", action="store_true", help="Never call the network; use cache, else the template")
    p.add_argument("--finding", action="append", help="Explain only this finding ID (repeatable), e.g. F1")
    p.add_argument("--max-findings", type=int, default=8, help="Cap findings sent to a model per request")
    p.add_argument("--show-prompt", action="store_true", help="Print the exact prompt that would be sent, then exit")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.set_defaults(func=_cmd_explain)


def _cmd_explain(args: Any) -> int:
    policy = parse_secpol_file(args.secpol)
    ifs = parse_ifs_file(args.ifs) if args.ifs else None
    findings, path_res = run_all_checks(policy, ifs=ifs, include_paths=True)
    if not findings:
        sys.stdout.write("No findings: nothing to explain.\n")
        return 0
    remediation = remediate_policy_text(Path(args.secpol).read_text(encoding="utf-8"), str(args.secpol), ifs=ifs)
    facts = build_facts(
        findings, path_res, remediation.cut_edges, sorted(policy.types),
        remediation_verified=remediation.after_chains == 0,
        remediation_after_chains=remediation.after_chains,
    )
    ids = args.finding or list(facts["findings"])[: args.max_findings]
    bad = [i for i in ids if i not in facts["findings"]]
    if bad:
        sys.stderr.write(f"ERROR: unknown finding ID(s): {', '.join(bad)} (valid: F1..F{len(findings)})\n")
        return 2
    if args.show_prompt:
        sys.stdout.write("--- system ---\n" + SYSTEM_PROMPT + "\n--- user ---\n" + build_user_prompt(facts, ids) + "\n")
        return 0
    if args.provider == "anthropic":
        provider: Any = AnthropicProvider(args.model, os.environ.get("ANTHROPIC_API_KEY"))
        if not provider.api_key and not args.offline:
            sys.stderr.write("ERROR: --provider anthropic needs ANTHROPIC_API_KEY (or use --offline with a cache).\n")
            return 2
    else:
        provider = TemplateProvider()
    results = explain_findings(
        facts, ids, provider, cache=Cache(Path(args.cache_dir) if args.cache_dir else None),
        offline=args.offline, model=args.model,
    )
    if args.format == "json":
        sys.stdout.write(json.dumps({"facts": facts, "explanations": results}, indent=2, default=str) + "\n")
    else:
        sys.stdout.write(format_results(facts, results))
    return 0
