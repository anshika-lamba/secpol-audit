"""Policy-to-policy privilege & escalation-chain diff gate (`secpol-audit diff`)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from secpol_audit.ir import PolicyIR
from secpol_audit.paths import (
    SinkConfig,
    _attach_matches_link,
    _is_privileged_attach,
    analyze_paths,
    collect_type_abilities,
    collect_type_attaches,
    is_privileged_ability,
)


@dataclass
class PolicyDiffResult:
    """Structured diff between an old and new QNX 8.0 `.secpol` policy."""

    old_path: str
    new_path: str
    added_types: list[str] = field(default_factory=list)
    removed_types: list[str] = field(default_factory=list)
    added_abilities: list[dict[str, Any]] = field(default_factory=list)
    removed_abilities: list[dict[str, Any]] = field(default_factory=list)
    added_privileged_abilities: list[dict[str, Any]] = field(default_factory=list)
    removed_privileged_abilities: list[dict[str, Any]] = field(default_factory=list)
    added_attaches: list[dict[str, Any]] = field(default_factory=list)
    removed_attaches: list[dict[str, Any]] = field(default_factory=list)
    added_privileged_attaches: list[dict[str, Any]] = field(default_factory=list)
    added_links: list[dict[str, Any]] = field(default_factory=list)
    removed_links: list[dict[str, Any]] = field(default_factory=list)
    added_privileged_links: list[dict[str, Any]] = field(default_factory=list)
    added_channel_connects: list[dict[str, Any]] = field(default_factory=list)
    removed_channel_connects: list[dict[str, Any]] = field(default_factory=list)
    added_privileged_channel_connects: list[dict[str, Any]] = field(default_factory=list)
    added_class_permissions: list[dict[str, Any]] = field(default_factory=list)
    removed_class_permissions: list[dict[str, Any]] = field(default_factory=list)
    added_escalation_edges: list[dict[str, Any]] = field(default_factory=list)
    removed_escalation_edges: list[dict[str, Any]] = field(default_factory=list)
    added_escalation_chains: list[dict[str, Any]] = field(default_factory=list)
    removed_escalation_chains: list[dict[str, Any]] = field(default_factory=list)
    old_chain_count: int = 0
    new_chain_count: int = 0

    @property
    def chain_delta(self) -> int:
        return self.new_chain_count - self.old_chain_count

    @property
    def has_privilege_expansion(self) -> bool:
        return bool(
            self.added_escalation_chains
            or self.added_privileged_abilities
            or self.added_escalation_edges
            or self.added_privileged_attaches
            or self.added_privileged_links
            or self.added_privileged_channel_connects
            or self.added_class_permissions
        )

    def chain_summary_line(self) -> str:
        delta = self.chain_delta
        noun = "escalation chain" if abs(delta) == 1 else "escalation chains"
        if delta > 0:
            sign = f"+{delta}"
        elif delta < 0:
            sign = f"{delta}"
        else:
            sign = "0"
        return f"{sign} {noun} ({self.new_chain_count} remaining)"

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_policy": self.old_path,
            "new_policy": self.new_path,
            "has_privilege_expansion": self.has_privilege_expansion,
            "chain_summary": self.chain_summary_line(),
            "old_chain_count": self.old_chain_count,
            "new_chain_count": self.new_chain_count,
            "chain_delta": self.chain_delta,
            "added_types": self.added_types,
            "removed_types": self.removed_types,
            "added_abilities": self.added_abilities,
            "removed_abilities": self.removed_abilities,
            "added_privileged_abilities": self.added_privileged_abilities,
            "removed_privileged_abilities": self.removed_privileged_abilities,
            "added_attaches": self.added_attaches,
            "removed_attaches": self.removed_attaches,
            "added_privileged_attaches": self.added_privileged_attaches,
            "added_links": self.added_links,
            "removed_links": self.removed_links,
            "added_privileged_links": self.added_privileged_links,
            "added_channel_connects": self.added_channel_connects,
            "removed_channel_connects": self.removed_channel_connects,
            "added_privileged_channel_connects": self.added_privileged_channel_connects,
            "added_class_permissions": self.added_class_permissions,
            "removed_class_permissions": self.removed_class_permissions,
            "added_escalation_edges": self.added_escalation_edges,
            "removed_escalation_edges": self.removed_escalation_edges,
            "added_escalation_chains": self.added_escalation_chains,
            "removed_escalation_chains": self.removed_escalation_chains,
        }


def _collect_ability_set(policy: PolicyIR) -> dict[tuple[str, str], dict[str, Any]]:
    abilities_by_type = collect_type_abilities(policy)
    result: dict[tuple[str, str], dict[str, Any]] = {}
    for tname, specs in abilities_by_type.items():
        for spec, _via in specs:
            key = (tname, spec.canonical())
            if key not in result:
                is_priv, reason = is_privileged_ability(spec)
                result[key] = {
                    "type": tname,
                    "ability": spec.canonical(),
                    "privileged": is_priv,
                    "reason": reason,
                    "severity": "HIGH" if is_priv else "INFO",
                }
    return result


def _collect_attach_set(policy: PolicyIR, cfg: SinkConfig) -> dict[tuple[str, str, str], dict[str, Any]]:
    attaches_by_type = collect_type_attaches(policy)
    result: dict[tuple[str, str, str], dict[str, Any]] = {}
    for tname, entries in attaches_by_type.items():
        for ftype, path, raw, channel_type in entries:
            key = (tname, raw, channel_type or "")
            if key not in result:
                is_priv, reason = _is_privileged_attach(ftype, path, cfg)
                # Wildcard attach paths (`*` or `...`) are also privilege-expanding
                if not is_priv and ("*" in path or "..." in path):
                    is_priv = True
                    reason = f"wildcard_attach:{raw}"
                result[key] = {
                    "type": tname,
                    "path": raw,
                    "channel_type": channel_type,
                    "privileged": is_priv,
                    "reason": reason,
                    "severity": "CRITICAL" if is_priv else "INFO",
                }
    return result


def _collect_link_set(
    policy: PolicyIR,
    cfg: SinkConfig,
    priv_attach_raws: set[str],
) -> dict[tuple[str, str], dict[str, Any]]:
    result: dict[tuple[str, str], dict[str, Any]] = {}
    for rule in policy.link_rules:
        for t in rule.types:
            for concrete_t, _ in policy.expand_subject(t, allow_default_rules=False):
                if concrete_t not in policy.types:
                    continue
                for lpath in rule.paths:
                    key = (concrete_t, lpath)
                    if key not in result:
                        is_priv, reason = _is_privileged_attach(None, lpath, cfg)
                        if not is_priv and ("*" in lpath or "..." in lpath):
                            is_priv = True
                            reason = f"wildcard_link:{lpath}"
                        if not is_priv and any(_attach_matches_link(ap, lpath) for ap in priv_attach_raws):
                            is_priv = True
                            reason = f"link_to_privileged_attach:{lpath}"
                        result[key] = {
                            "type": concrete_t,
                            "path": lpath,
                            "privileged": is_priv,
                            "reason": reason,
                            "severity": "HIGH" if is_priv else "INFO",
                        }
    return result


def _collect_channel_connect_set(
    policy: PolicyIR,
    sink_types: set[str],
) -> dict[tuple[str, str], dict[str, Any]]:
    result: dict[tuple[str, str], dict[str, Any]] = {}
    for crule in policy.connect_rules:
        for src in crule.sources:
            for concrete_src, _ in policy.expand_subject(src):
                if concrete_src not in policy.types:
                    continue
                for dst in crule.targets:
                    expanded = (
                        [(concrete_src, None)]
                        if dst == "self"
                        else policy.expand_subject(dst, allow_default_rules=False)
                    )
                    for concrete_dst, _ in expanded:
                        if concrete_dst not in policy.types:
                            continue
                        key = (concrete_src, concrete_dst)
                        if key not in result:
                            is_priv = concrete_dst in sink_types
                            result[key] = {
                                "src": concrete_src,
                                "dst": concrete_dst,
                                "privileged": is_priv,
                                "severity": "MEDIUM" if is_priv else "INFO",
                            }
    return result


def _collect_class_perm_set(policy: PolicyIR) -> dict[tuple[str, str, str, str], dict[str, Any]]:
    result: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for clrule in policy.class_rules:
        for src in clrule.sources:
            for concrete_src, _ in policy.expand_subject(src):
                if concrete_src not in policy.types:
                    continue
                for dst in clrule.targets:
                    expanded = (
                        [(concrete_src, None)]
                        if dst == "self"
                        else policy.expand_subject(dst, allow_default_rules=False)
                    )
                    for concrete_dst, _ in expanded:
                        if concrete_dst not in policy.types:
                            continue
                        for perm in clrule.permissions:
                            key = (concrete_src, concrete_dst, clrule.class_name, perm)
                            if key not in result:
                                result[key] = {
                                    "src": concrete_src,
                                    "dst": concrete_dst,
                                    "class": clrule.class_name,
                                    "permission": perm,
                                    "severity": "MEDIUM",
                                }
    return result


def diff_policies(old_policy: PolicyIR, new_policy: PolicyIR) -> PolicyDiffResult:
    """Compare two parsed QNX 8.0 policies and detect any privilege/escalation expansion."""
    cfg = SinkConfig()
    old_types = set(old_policy.types.keys())
    new_types = set(new_policy.types.keys())

    old_ab = _collect_ability_set(old_policy)
    new_ab = _collect_ability_set(new_policy)

    added_ab = [new_ab[k] for k in sorted(set(new_ab) - set(old_ab))]
    removed_ab = [old_ab[k] for k in sorted(set(old_ab) - set(new_ab))]
    added_priv_ab = [item for item in added_ab if item["privileged"]]
    removed_priv_ab = [item for item in removed_ab if item["privileged"]]

    old_paths = analyze_paths(old_policy)
    new_paths = analyze_paths(new_policy)

    old_attaches = _collect_attach_set(old_policy, cfg)
    new_attaches = _collect_attach_set(new_policy, cfg)
    added_attaches = [new_attaches[k] for k in sorted(set(new_attaches) - set(old_attaches))]
    removed_attaches = [old_attaches[k] for k in sorted(set(old_attaches) - set(new_attaches))]
    added_priv_attaches = [item for item in added_attaches if item["privileged"]]

    old_priv_attach_raws = {v["path"] for v in old_attaches.values() if v["privileged"]}
    new_priv_attach_raws = {v["path"] for v in new_attaches.values() if v["privileged"]}
    old_links = _collect_link_set(old_policy, cfg, old_priv_attach_raws)
    new_links = _collect_link_set(new_policy, cfg, new_priv_attach_raws)
    added_links = [new_links[k] for k in sorted(set(new_links) - set(old_links))]
    removed_links = [old_links[k] for k in sorted(set(old_links) - set(new_links))]
    added_priv_links = [item for item in added_links if item["privileged"]]

    def _is_high_impact_connect_sink(meta: dict[str, Any]) -> bool:
        reasons = meta.get("sink_reasons") or []
        return any(
            not (r.startswith("ability:") and r.endswith("pathspace"))
            for r in reasons
        )

    old_sinks = {t for t, meta in old_paths.nodes.items() if _is_high_impact_connect_sink(meta)}
    new_sinks = {t for t, meta in new_paths.nodes.items() if _is_high_impact_connect_sink(meta)}
    old_connects = _collect_channel_connect_set(old_policy, old_sinks)
    new_connects = _collect_channel_connect_set(new_policy, new_sinks)
    added_connects = [new_connects[k] for k in sorted(set(new_connects) - set(old_connects))]
    removed_connects = [old_connects[k] for k in sorted(set(old_connects) - set(new_connects))]
    added_priv_connects = [item for item in added_connects if item["privileged"]]

    old_class_perms = _collect_class_perm_set(old_policy)
    new_class_perms = _collect_class_perm_set(new_policy)
    added_class_perms = [new_class_perms[k] for k in sorted(set(new_class_perms) - set(old_class_perms))]
    removed_class_perms = [old_class_perms[k] for k in sorted(set(old_class_perms) - set(new_class_perms))]

    old_edge_map = {
        (e.src, e.dst, e.mechanism): {
            "src": e.src,
            "dst": e.dst,
            "mechanism": e.mechanism,
            "severity": "HIGH",
        }
        for e in old_paths.escalation_edges
    }
    new_edge_map = {
        (e.src, e.dst, e.mechanism): {
            "src": e.src,
            "dst": e.dst,
            "mechanism": e.mechanism,
            "severity": "HIGH",
        }
        for e in new_paths.escalation_edges
    }
    added_edges = [new_edge_map[k] for k in sorted(set(new_edge_map) - set(old_edge_map))]
    removed_edges = [old_edge_map[k] for k in sorted(set(old_edge_map) - set(new_edge_map))]

    def _chain_key(p: Any) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
        return (
            p.nodes,
            tuple(e.mechanism for e in p.edges),
            tuple(sorted(p.sink_reasons)),
        )

    old_chain_map = {_chain_key(p): {**p.to_dict(), "severity": "CRITICAL"} for p in old_paths.escalation_paths}
    new_chain_map = {_chain_key(p): {**p.to_dict(), "severity": "CRITICAL"} for p in new_paths.escalation_paths}
    added_chains = [new_chain_map[k] for k in sorted(set(new_chain_map) - set(old_chain_map))]
    removed_chains = [old_chain_map[k] for k in sorted(set(old_chain_map) - set(new_chain_map))]

    return PolicyDiffResult(
        old_path=old_policy.source_path,
        new_path=new_policy.source_path,
        added_types=sorted(new_types - old_types),
        removed_types=sorted(old_types - new_types),
        added_abilities=added_ab,
        removed_abilities=removed_ab,
        added_privileged_abilities=added_priv_ab,
        removed_privileged_abilities=removed_priv_ab,
        added_attaches=added_attaches,
        removed_attaches=removed_attaches,
        added_privileged_attaches=added_priv_attaches,
        added_links=added_links,
        removed_links=removed_links,
        added_privileged_links=added_priv_links,
        added_channel_connects=added_connects,
        removed_channel_connects=removed_connects,
        added_privileged_channel_connects=added_priv_connects,
        added_class_permissions=added_class_perms,
        removed_class_permissions=removed_class_perms,
        added_escalation_edges=added_edges,
        removed_escalation_edges=removed_edges,
        added_escalation_chains=added_chains,
        removed_escalation_chains=removed_chains,
        old_chain_count=len(old_paths.escalation_paths),
        new_chain_count=len(new_paths.escalation_paths),
    )
