"""Transitive privilege-escalation graph & path analyzer for QNX 8.0 policies."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
import fnmatch
from typing import Any

from secpol_audit.ir import (
    AbilitySpec,
    EscalationPath,
    Finding,
    GraphEdge,
    IfsIR,
    IPCDeputyPath,
    PathAnalysisResult,
    PolicyIR,
    Severity,
)

DEFAULT_PRIVILEGED_ABILITIES = frozenset(
    {
        "mem_phys",
        "prot_exec",
        "mac_policy",
        "pathspace",
        "io",
        "able_create",
        "able_priv",
        "channel_connect",
    }
)

SENSITIVE_UNLOCK_ABILITIES = frozenset(
    {
        "mem_phys",
        "prot_exec",
        "mac_policy",
        "pathspace",
        "io",
        "setuid",
        "setgid",
        "gain_priv",
        "able_create",
        "able_priv",
        "channel_connect",
    }
)

DEFAULT_PRIVILEGED_ATTACH_PATTERNS = (
    # QNX demo and common resource-manager endpoints. These are heuristic
    # defaults, not universal claims that every deployment treats them as privileged.
    "/dev/can_ctrl",
    "/dev/name/local/can_ctrl",
    "/dev/name/global/can_ctrl",
    "/dev/mem",
    "/dev/io*",
    "/dev/shmem",
    "/dev/pci*",
    "/dev/bpf*",
    "/dev/socket",
    "/dev/socket/*",
    "/proc",
    "/proc/*",
    "/system",
    "/system/*",
)


@dataclass(frozen=True)
class SinkConfig:
    """Configuration defining what constitutes a high-privilege sink."""

    privileged_abilities: frozenset[str] = DEFAULT_PRIVILEGED_ABILITIES
    sensitive_unlock_abilities: frozenset[str] = SENSITIVE_UNLOCK_ABILITIES
    privileged_attach_patterns: tuple[str, ...] = DEFAULT_PRIVILEGED_ATTACH_PATTERNS


def _range_may_include_zero(value: str) -> bool:
    """Recognize numeric QNX ranges that include ID zero."""
    lower = value.strip().split("-", 1)[0].strip()
    if not lower:
        return False
    try:
        number = int(lower, 0)
    except ValueError:
        try:
            number = int(lower, 10)
        except ValueError:
            return False
    return number == 0


def is_privileged_ability(spec: AbilitySpec, config: SinkConfig | None = None) -> tuple[bool, str | None]:
    """Return (is_priv, reason) if an ability grants high-privilege capability."""
    cfg = config or SinkConfig()
    if spec.excluded:
        return False, None
    if spec.name in cfg.privileged_abilities:
        return True, f"ability:{spec.canonical()}"
    if spec.name in {"setuid", "setgid"}:
        if not spec.args:
            return True, f"ability:{spec.name}(unrestricted)"
        if any(_range_may_include_zero(arg) for arg in spec.args):
            return True, f"ability:{spec.canonical()}"
    if spec.name == "gain_priv":
        # Missing privilege subranges are treated conservatively: the analyzer
        # cannot prove which privileges may be acquired through a type switch.
        if not spec.args:
            return True, "ability:gain_priv(unbounded)"
        for arg in spec.args:
            if arg in cfg.privileged_abilities or arg in {"setuid", "setgid"}:
                return True, f"ability:{spec.canonical()}"
    if spec.has_unlock and spec.name in cfg.sensitive_unlock_abilities:
        return True, f"unlocked:{spec.canonical()}"
    return False, None


def _path_pattern_may_cover_sink(rule_path: str, sink_pattern: str) -> bool:
    """Check overlap between QNX attach globs and configured sink globs."""
    rule = rule_path.rstrip("/") or "/"
    sink = sink_pattern.rstrip("/") or "/"
    if rule == sink:
        return True
    if rule.endswith("/...") or rule == "...":
        prefix = rule[:-4].rstrip("/") if rule.endswith("/...") else ""
        if not prefix or sink == prefix or sink.startswith(prefix + "/"):
            return True
    # Check both directions: a broad policy glob may subsume a sink glob,
    # while a sink glob may subsume a concrete policy path.
    return fnmatch.fnmatchcase(sink, rule) or fnmatch.fnmatchcase(rule, sink)


def _is_privileged_attach(ftype: str | None, path: str, config: SinkConfig) -> tuple[bool, str | None]:
    if ftype == "*":
        return True, f"attach:*:{path}"
    if any(_path_pattern_may_cover_sink(path, pattern) for pattern in config.privileged_attach_patterns):
        return True, f"attach:{path}"
    return False, None


def _normalize_reason_key(reason: str) -> str:
    """Normalize sink capability keys so privilege gain comparison is semantic."""
    if reason.startswith("ability:"):
        body = reason[len("ability:") :]
        # Strip modifiers like nonroot/noinherit
        tokens = body.split()
        core = tokens[-1] if tokens else body
        name = core.split(":", 1)[0]
        if name == "setuid":
            return "ability:setuid:0"
        if name == "gain_priv" and ":" in core:
            arg_str = core.split(":", 1)[1]
            norm_args = ",".join(sorted(a.strip() for a in arg_str.split(",") if a.strip()))
            return f"ability:gain_priv:{norm_args}"
        return f"ability:{name}"
    return reason


def _classify_trust_zone(
    type_name: str,
    *,
    is_sink: bool,
    is_escalation_source: bool,
) -> str:
    """Assign a layered UI trust zone for BloodHound-style visualization."""
    lower = type_name.lower()
    if any(k in lower for k in ("slogger", "secpol", "procnto", "sysmgr", "core", "init", "boot")):
        return "Core"
    if is_sink or any(k in lower for k in ("hal", "drv", "driver", "can", "lidar", "cam", "safety", "kernel")):
        return "Safety-Critical HAL"
    if is_escalation_source or any(k in lower for k in ("ivi", "ui", "hmi", "untrust", "guest", "web", "app", "ext")):
        return "Untrusted"
    return "Middleware"


def _attach_matches_link(attach_path: str, link_path: str) -> bool:
    """Check if an `allow_link` path targets a namespace attached by `allow_attach`."""
    # Strip optional ftype prefix like `mount+:`
    a = attach_path.split(":", 1)[1] if ":" in attach_path else attach_path
    normalized_link_path = link_path.split(":", 1)[1] if ":" in link_path else link_path
    if a == normalized_link_path:
        return True
    if a.endswith("..."):
        prefix = a[:-3].rstrip("/")
        if normalized_link_path == prefix or normalized_link_path.startswith(prefix + "/"):
            return True
    if normalized_link_path.endswith("..."):
        prefix = normalized_link_path[:-3].rstrip("/")
        if a == prefix or a.startswith(prefix + "/"):
            return True
    return fnmatch.fnmatch(normalized_link_path, a) or fnmatch.fnmatch(a, normalized_link_path)


def collect_type_abilities(policy: PolicyIR) -> dict[str, list[tuple[AbilitySpec, str | None]]]:
    """Expand all ability rules across types, attributes, and `default_rules`."""
    per_type: dict[str, list[tuple[AbilitySpec, str | None]]] = {t: [] for t in policy.types}
    for rule in policy.ability_rules:
        for src in rule.sources:
            for concrete_src, via_attr in policy.expand_subject(src):
                if concrete_src not in per_type:
                    continue
                for spec in rule.abilities:
                    per_type[concrete_src].append((spec, via_attr))
    return per_type


def collect_type_attaches(policy: PolicyIR) -> dict[str, list[tuple[str | None, str, str, str | None]]]:
    """Expand all `allow_attach` rules per concrete type: `(ftype, path, raw, channel_type)`."""
    per_type: dict[str, list[tuple[str | None, str, str, str | None]]] = {t: [] for t in policy.types}
    for rule in policy.attach_rules:
        for t in rule.types:
            for concrete_t, _ in policy.expand_subject(t, allow_default_rules=False):
                if concrete_t not in per_type:
                    continue
                for ap in rule.paths:
                    per_type[concrete_t].append((ap.ftype, ap.path, ap.raw, rule.channel_type))
    return per_type


def analyze_paths(
    policy: PolicyIR,
    *,
    ifs: IfsIR | None = None,
    sink_config: SinkConfig | None = None,
    from_type: str | None = None,
    to_type: str | None = None,
    max_depth: int = 6,
    max_paths_per_pair: int = 5,
) -> PathAnalysisResult:
    """Build the QNX security-policy graph and find all transitive privilege-escalation paths."""
    cfg = sink_config or SinkConfig()
    abilities_by_type = collect_type_abilities(policy)
    attaches_by_type = collect_type_attaches(policy)

    # Map IFS bindings per type (for inspector metadata)
    ifs_bindings: dict[str, list[dict[str, Any]]] = defaultdict(list)
    if ifs is not None:
        for cmd in ifs.commands:
            if cmd.on_type:
                ifs_bindings[cmd.on_type].append(
                    {
                        "executable": cmd.executable,
                        "raw": cmd.raw,
                        "location": cmd.span.format_loc(),
                        "line": cmd.span.line,
                    }
                )

    # Classify sinks and collect reasons
    sink_reasons_by_type: dict[str, list[str]] = {}
    sink_keys_by_type: dict[str, set[str]] = {}
    for tname in sorted(policy.types):
        reasons: list[str] = []
        seen_r: set[str] = set()
        for spec, _ in abilities_by_type[tname]:
            is_priv, reason = is_privileged_ability(spec, cfg)
            if is_priv and reason and reason not in seen_r:
                seen_r.add(reason)
                reasons.append(reason)
        for ftype, path, _raw, _ct in attaches_by_type[tname]:
            is_priv, reason = _is_privileged_attach(ftype, path, cfg)
            if is_priv and reason and reason not in seen_r:
                seen_r.add(reason)
                reasons.append(reason)
        sink_reasons_by_type[tname] = reasons
        sink_keys_by_type[tname] = {_normalize_reason_key(r) for r in reasons}

    escalation_edges: list[GraphEdge] = []
    review_edges: list[GraphEdge] = []
    findings: list[Finding] = []

    # Track direct settypeid pairs `(src, dst)` to validate `derive_type`
    settypeid_pairs: set[tuple[str, str]] = set()
    seen_esc_keys: set[tuple[str, str, str, str, int]] = set()
    seen_rev_keys: set[tuple[str, str, str, str, int]] = set()

    # 1. Ability-based edges (`settypeid` = ESCALATION, `channel_connect` = REVIEW_ONLY)
    for rule in policy.ability_rules:
        for src in rule.sources:
            for concrete_src, via_attr in policy.expand_subject(src):
                if concrete_src not in policy.types:
                    continue
                for spec in rule.abilities:
                    if spec.excluded:
                        continue
                    if spec.name == "settypeid":
                        if not spec.args:
                            findings.append(
                                Finding(
                                    rule_id="UNRESTRICTED_SETTYPEID",
                                    severity=Severity.CRITICAL,
                                    message=(
                                        f"Type '{concrete_src}' grants unrestricted 'settypeid' without target "
                                        "subrange; process can transition to any declared security type"
                                    ),
                                    span=spec.span,
                                    remediation=(
                                        f"Restrict 'settypeid' on '{concrete_src}' to explicit target type(s), "
                                        "e.g. 'settypeid:<target_type>'."
                                    ),
                                    metadata={"source": concrete_src, "ability": spec.canonical()},
                                )
                            )
                            for concrete_dst in sorted(policy.types):
                                if concrete_dst == concrete_src:
                                    continue
                                settypeid_pairs.add((concrete_src, concrete_dst))
                                key = (concrete_src, concrete_dst, "settypeid", spec.span.file, spec.span.line)
                                if key not in seen_esc_keys:
                                    seen_esc_keys.add(key)
                                    escalation_edges.append(
                                        GraphEdge(
                                            src=concrete_src,
                                            dst=concrete_dst,
                                            kind="ESCALATION",
                                            mechanism="settypeid",
                                            span=spec.span,
                                            raw=rule.raw,
                                            via_attribute=via_attr,
                                        )
                                    )
                        for target in spec.args:
                            expanded_targets = (
                                [(concrete_src, None)]
                                if target == "self"
                                else policy.expand_subject(target, allow_default_rules=False)
                            )
                            for concrete_dst, _ in expanded_targets:
                                if concrete_dst not in policy.types:
                                    continue
                                settypeid_pairs.add((concrete_src, concrete_dst))
                                key = (concrete_src, concrete_dst, "settypeid", spec.span.file, spec.span.line)
                                if key not in seen_esc_keys:
                                    seen_esc_keys.add(key)
                                    escalation_edges.append(
                                        GraphEdge(
                                            src=concrete_src,
                                            dst=concrete_dst,
                                            kind="ESCALATION",
                                            mechanism="settypeid",
                                            span=spec.span,
                                            raw=rule.raw,
                                            via_attribute=via_attr,
                                        )
                                    )
                    elif spec.name == "channel_connect":
                        # An omitted subrange does not constrain the target type.
                        targets = spec.args if spec.args else tuple(sorted(policy.types))
                        for target in targets:
                            expanded_targets = (
                                [(concrete_src, None)]
                                if target == "self"
                                else policy.expand_subject(target, allow_default_rules=False)
                            )
                            for concrete_dst, _ in expanded_targets:
                                if concrete_dst not in policy.types:
                                    continue
                                key = (concrete_src, concrete_dst, "channel_connect", spec.span.file, spec.span.line)
                                if key not in seen_rev_keys:
                                    seen_rev_keys.add(key)
                                    review_edges.append(
                                        GraphEdge(
                                            src=concrete_src,
                                            dst=concrete_dst,
                                            kind="REVIEW_ONLY",
                                            mechanism="channel_connect",
                                            span=spec.span,
                                            raw=rule.raw,
                                            via_attribute=via_attr,
                                        )
                                    )

    # 2. `derive_type` rules: ESCALATION edge if matching `settypeid`, else DANGLING_DERIVE_TYPE warning
    for drule in policy.derive_rules:
        src_list = policy.expand_subject(drule.src_type, allow_default_rules=False)
        dst_list = policy.expand_subject(drule.dst_type, allow_default_rules=False)
        for concrete_src, via_attr in src_list:
            for concrete_dst, _ in dst_list:
                if concrete_src not in policy.types or concrete_dst not in policy.types:
                    continue
                if (concrete_src, concrete_dst) in settypeid_pairs:
                    key = (concrete_src, concrete_dst, "derive_type", drule.span.file, drule.span.line)
                    if key not in seen_esc_keys:
                        seen_esc_keys.add(key)
                        escalation_edges.append(
                            GraphEdge(
                                src=concrete_src,
                                dst=concrete_dst,
                                kind="ESCALATION",
                                mechanism="derive_type",
                                span=drule.span,
                                raw=drule.raw,
                                via_attribute=via_attr,
                            )
                        )
                else:
                    findings.append(
                        Finding(
                            rule_id="DANGLING_DERIVE_TYPE",
                            severity=Severity.WARNING,
                            message=(
                                f"derive_type '{concrete_src} {drule.name} {concrete_dst}' has no matching "
                                f"'settypeid:{concrete_dst}' ability on '{concrete_src}'"
                            ),
                            span=drule.span,
                            remediation=(
                                f"Either remove the unused derive_type rule or explicitly grant "
                                f"settypeid:{concrete_dst} if the transition is intentional."
                            ),
                            metadata={"src": concrete_src, "dst": concrete_dst, "name": drule.name},
                        )
                    )

    # 3. `default_spawn_type` rules: ESCALATION edge
    for srule in policy.default_spawn_rules:
        src_list = policy.expand_subject(srule.src_type, allow_default_rules=False)
        dst_list = policy.expand_subject(srule.dst_type, allow_default_rules=False)
        for concrete_src, via_attr in src_list:
            for concrete_dst, _ in dst_list:
                if concrete_src not in policy.types or concrete_dst not in policy.types:
                    continue
                key = (concrete_src, concrete_dst, "default_spawn_type", srule.span.file, srule.span.line)
                if key not in seen_esc_keys:
                    seen_esc_keys.add(key)
                    escalation_edges.append(
                        GraphEdge(
                            src=concrete_src,
                            dst=concrete_dst,
                            kind="ESCALATION",
                            mechanism="default_spawn_type",
                            span=srule.span,
                            raw=srule.raw,
                            via_attribute=via_attr,
                        )
                    )

    # 4. `allow A B : channel connect;` -> REVIEW_ONLY edges (NEVER escalation)
    for crule in policy.connect_rules:
        for src in crule.sources:
            for concrete_src, via_attr in policy.expand_subject(src):
                if concrete_src not in policy.types:
                    continue
                for dst in crule.targets:
                    expanded_dsts = (
                        [(concrete_src, None)]
                        if dst == "self"
                        else policy.expand_subject(dst, allow_default_rules=False)
                    )
                    for concrete_dst, _ in expanded_dsts:
                        if concrete_dst not in policy.types:
                            continue
                        key = (concrete_src, concrete_dst, "channel_connect", crule.span.file, crule.span.line)
                        if key not in seen_rev_keys:
                            seen_rev_keys.add(key)
                            review_edges.append(
                                GraphEdge(
                                    src=concrete_src,
                                    dst=concrete_dst,
                                    kind="REVIEW_ONLY",
                                    mechanism="channel_connect",
                                    span=crule.span,
                                    raw=crule.raw,
                                    via_attribute=via_attr,
                                )
                            )

    # 5. `allow_link` -> REVIEW_ONLY edges to types attaching matching paths
    for lrule in policy.link_rules:
        for t in lrule.types:
            for concrete_src, via_attr in policy.expand_subject(t, allow_default_rules=False):
                if concrete_src not in policy.types:
                    continue
                for lpath in lrule.paths:
                    for target_t, target_attaches in attaches_by_type.items():
                        if target_t == concrete_src:
                            continue
                        if any(_attach_matches_link(ap_raw, lpath) for _, _, ap_raw, _ in target_attaches):
                            key = (concrete_src, target_t, "allow_link", lrule.span.file, lrule.span.line)
                            if key not in seen_rev_keys:
                                seen_rev_keys.add(key)
                                review_edges.append(
                                    GraphEdge(
                                        src=concrete_src,
                                        dst=target_t,
                                        kind="REVIEW_ONLY",
                                        mechanism="allow_link",
                                        span=lrule.span,
                                        raw=lrule.raw,
                                        via_attribute=via_attr,
                                    )
                                )

    # Static IPC deputy-candidate pass. Traverse only channel_connect review edges;
    # never mix these with settypeid/derive_type/default_spawn_type transitions.
    # A destination must expose an additional privileged ability or configured
    # privileged attach. channel_connect itself is excluded as a sink capability.
    ipc_adjacency: dict[str, list[GraphEdge]] = defaultdict(list)
    ipc_edge_seen: set[tuple[str, str]] = set()
    for edge in review_edges:
        if edge.mechanism != "channel_connect" or edge.src == edge.dst:
            continue
        pair = (edge.src, edge.dst)
        if pair not in ipc_edge_seen:
            ipc_edge_seen.add(pair)
            ipc_adjacency[edge.src].append(edge)
    for edges in ipc_adjacency.values():
        edges.sort(key=lambda edge: (edge.dst, edge.span.file, edge.span.line))

    ipc_sink_reasons = {
        tname: tuple(
            reason for reason in reasons
            if _normalize_reason_key(reason) != "ability:channel_connect"
        )
        for tname, reasons in sink_reasons_by_type.items()
    }
    ipc_sink_keys = {
        tname: {_normalize_reason_key(reason) for reason in reasons}
        for tname, reasons in ipc_sink_reasons.items()
    }
    ipc_deputy_paths: list[IPCDeputyPath] = []
    ipc_sources = [from_type] if from_type is not None else sorted(policy.types)
    for source in ipc_sources:
        if source not in policy.types:
            continue
        source_keys = ipc_sink_keys.get(source, set())
        queue_ipc: deque[tuple[str, tuple[str, ...], tuple[GraphEdge, ...]]] = deque(
            [(source, (source,), ())]
        )
        visited = {source}
        while queue_ipc:
            current, nodes_so_far, edges_so_far = queue_ipc.popleft()
            if len(edges_so_far) >= max_depth:
                continue
            for edge in ipc_adjacency.get(current, []):
                target = edge.dst
                if target in visited:
                    continue
                new_nodes = nodes_so_far + (target,)
                new_edges = edges_so_far + (edge,)
                if to_type is None or target == to_type:
                    target_reasons = ipc_sink_reasons.get(target, ())
                    gained = ipc_sink_keys.get(target, set()) - source_keys
                    if target_reasons and gained:
                        ipc_deputy_paths.append(
                            IPCDeputyPath(
                                source=source,
                                sink=target,
                                nodes=new_nodes,
                                edges=new_edges,
                                sink_reasons=tuple(
                                    reason for reason in target_reasons
                                    if _normalize_reason_key(reason) in gained
                                ),
                                hops=len(new_edges),
                            )
                        )
                # BFS guarantees this is the shortest path to this endpoint. Keep
                # traversing through it as well: a later endpoint may expose still
                # more privileged capabilities through another IPC hop.
                visited.add(target)
                queue_ipc.append((target, new_nodes, new_edges))

    ipc_deputy_paths.sort(key=lambda path: (path.hops, path.nodes))

    # Build adjacency list strictly from ESCALATION edges (ignoring self-loops!)
    # Deduplicate parallel edges between same (u, v) for path search while preserving determinism
    mech_priority = {"settypeid": 0, "default_spawn_type": 1, "derive_type": 2}
    best_edge: dict[tuple[str, str], GraphEdge] = {}
    for edge in escalation_edges:
        if edge.src == edge.dst:
            continue
        pair = (edge.src, edge.dst)
        if pair not in best_edge or mech_priority.get(edge.mechanism, 9) < mech_priority.get(
            best_edge[pair].mechanism, 9
        ):
            best_edge[pair] = edge

    adj: dict[str, list[GraphEdge]] = defaultdict(list)
    for (u, v), edge in sorted(best_edge.items()):
        adj[u].append(edge)

    # Discover shortest simple escalation paths via bounded BFS
    raw_paths: list[EscalationPath] = []
    sources_to_search = [from_type] if from_type is not None else sorted(policy.types)
    for src in sources_to_search:
        if src not in policy.types:
            continue
        src_keys = sink_keys_by_type.get(src, set())
        pair_counts: dict[tuple[str, str], int] = defaultdict(int)

        # Queue entries: (current_node, node_tuple, edge_tuple)
        queue: deque[tuple[str, tuple[str, ...], tuple[GraphEdge, ...]]] = deque()
        queue.append((src, (src,), ()))

        while queue:
            curr, nodes_so_far, edges_so_far = queue.popleft()
            depth = len(edges_so_far)
            if depth >= max_depth:
                continue

            for edge in adj.get(curr, []):
                nxt = edge.dst
                # Strict cycle & self-loop guard: never revisit any node already in current path
                if nxt in nodes_so_far:
                    continue

                new_nodes = nodes_so_far + (nxt,)
                new_edges = edges_so_far + (edge,)

                # Check if `nxt` is a genuine higher-privilege sink for `src`
                if to_type is None or nxt == to_type:
                    dst_reasons = sink_reasons_by_type.get(nxt, [])
                    dst_keys = sink_keys_by_type.get(nxt, set())
                    gained_keys = dst_keys - src_keys
                    if dst_reasons and gained_keys:
                        pair = (src, nxt)
                        if pair_counts[pair] < max_paths_per_pair:
                            pair_counts[pair] += 1
                            gained_reasons = tuple(
                                r for r in dst_reasons if _normalize_reason_key(r) in gained_keys
                            )
                            raw_paths.append(
                                EscalationPath(
                                    source=src,
                                    sink=nxt,
                                    nodes=new_nodes,
                                    edges=new_edges,
                                    sink_reasons=gained_reasons,
                                    hops=len(new_edges),
                                )
                            )

                # Continue exploring for longer chains through intermediate nodes
                if depth + 1 < max_depth:
                    queue.append((nxt, new_nodes, new_edges))

        # Completeness pass. The depth-bounded enumeration above is a display convenience
        # (it also caps paths per pair); it must never decide *whether* a source can escalate.
        # Any sink that is reachable and gains privilege but was not reached within
        # `max_depth` is added with its unbounded shortest path, so a long chain is reported
        # instead of silently dropped. Found by `secpol-audit bench` (9-hop chain).
        already = {sink for (_s, sink), cnt in pair_counts.items() if cnt}
        parent: dict[str, tuple[str, GraphEdge] | None] = {src: None}
        bfs: deque[str] = deque([src])
        while bfs:
            cur = bfs.popleft()
            for edge in adj.get(cur, []):
                if edge.dst not in parent:
                    parent[edge.dst] = (cur, edge)
                    bfs.append(edge.dst)
        for nxt in sorted(parent):
            if nxt == src or nxt in already or (to_type is not None and nxt != to_type):
                continue
            dst_reasons = sink_reasons_by_type.get(nxt, [])
            gained_keys = sink_keys_by_type.get(nxt, set()) - src_keys
            if not (dst_reasons and gained_keys):
                continue
            rev_nodes: list[str] = [nxt]
            rev_edges: list[GraphEdge] = []
            cursor = nxt
            while parent[cursor] is not None:
                prev, edge = parent[cursor]  # type: ignore[misc]
                rev_edges.append(edge)
                rev_nodes.append(prev)
                cursor = prev
            gained_reasons = tuple(r for r in dst_reasons if _normalize_reason_key(r) in gained_keys)
            raw_paths.append(
                EscalationPath(
                    source=src,
                    sink=nxt,
                    nodes=tuple(reversed(rev_nodes)),
                    edges=tuple(reversed(rev_edges)),
                    sink_reasons=gained_reasons,
                    hops=len(rev_edges),
                )
            )

    # Suppress strict-suffix subpaths when doing global analysis (so `ivi_ui_t -> diag_helper_t -> can_hal_t`
    # is reported as 1 maximal escalation chain rather than double-counting `diag_helper_t -> can_hal_t`).
    if from_type is None:
        all_node_tuples = [p.nodes for p in raw_paths]
        escalation_paths: list[EscalationPath] = []
        for escalation_path in raw_paths:
            is_strict_suffix = False
            plen = len(escalation_path.nodes)
            only_gain_priv = all(r.startswith("ability:gain_priv") for r in escalation_path.sink_reasons)
            for other in all_node_tuples:
                if len(other) > plen and other[-plen:] == escalation_path.nodes:
                    is_strict_suffix = True
                    break
                if only_gain_priv and len(other) > plen and other[:plen] == escalation_path.nodes:
                    is_strict_suffix = True
                    break
            if not is_strict_suffix:
                escalation_paths.append(escalation_path)
    else:
        escalation_paths = raw_paths

    # Deterministic ordering: shortest chains first, then lexicographically by node sequence
    escalation_paths.sort(key=lambda p: (p.hops, p.nodes))

    # Emit ESCALATION_CHAIN findings
    escalation_sources = {p.source for p in escalation_paths}
    for ep in escalation_paths:
        first_edge = ep.edges[0]
        findings.append(
            Finding(
                rule_id="ESCALATION_CHAIN",
                severity=Severity.CRITICAL,
                message=(
                    f"{ep.hops}-hop privilege escalation chain: {ep.chain_str()} "
                    f"(gains {', '.join(ep.sink_reasons)})"
                ),
                span=first_edge.span,
                remediation=(
                    f"Break the transition chain by removing unneeded settypeid/default_spawn_type "
                    f"edges along {ep.chain_str()}."
                ),
                metadata={
                    "source": ep.source,
                    "sink": ep.sink,
                    "nodes": list(ep.nodes),
                    "hops": ep.hops,
                    "beyond_display_depth": ep.hops > max_depth,
                    "sink_reasons": list(ep.sink_reasons),
                },
            )
        )

    # Assemble rich node metadata for CLI / JSON / interactive HTML workbench
    nodes: dict[str, dict[str, Any]] = {}
    for tname, tdecl in sorted(policy.types.items()):
        s_reasons = sink_reasons_by_type.get(tname, [])
        is_sink = len(s_reasons) > 0
        zone = _classify_trust_zone(
            tname,
            is_sink=is_sink,
            is_escalation_source=tname in escalation_sources,
        )
        chains_involving = [p.chain_str() for p in escalation_paths if tname in p.nodes]
        nodes[tname] = {
            "name": tname,
            "trust_zone": zone,
            "attributes": list(tdecl.attributes),
            "location": tdecl.span.to_dict(),
            "abilities": [
                {
                    "canonical": spec.canonical(),
                    "name": spec.name,
                    "args": list(spec.args),
                    "modifiers": list(spec.modifiers),
                    "privileged": is_privileged_ability(spec, cfg)[0],
                    "unlocked": spec.has_unlock,
                    "via_attribute": via_attr,
                    "location": spec.span.format_loc(),
                }
                for spec, via_attr in abilities_by_type[tname]
            ],
            "attaches": [
                {"ftype": ftype, "path": path, "raw": raw, "channel_type": ct}
                for ftype, path, raw, ct in attaches_by_type[tname]
            ],
            "is_sink": is_sink,
            "sink_reasons": s_reasons,
            "ifs_bindings": ifs_bindings.get(tname, []),
            "escalation_chains": chains_involving,
        }

    return PathAnalysisResult(
        nodes=nodes,
        escalation_edges=escalation_edges,
        review_edges=review_edges,
        escalation_paths=escalation_paths,
        findings=findings,
        ipc_deputy_paths=ipc_deputy_paths,
    )
