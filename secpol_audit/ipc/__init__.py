"""QNX IPC Topology & Observable Wait-For Deadlock Analyzer (Part E).

Uses Tarjan's strongly connected components (SCC) algorithm strictly on
observable wait-for edges (`SEND_BLOCKED`, `REPLY_BLOCKED`, `MUTEX_WAIT`)
to flag candidate deadlocks without claiming universal deadlock detection.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class IpcEdge:
    src_node: str  # e.g. "pid:100:tid:1" or "proc_a"
    dst_node: str
    relation: str  # "MSG_SEND" | "MSG_RECEIVE" | "MSG_REPLY" | "PULSE" | "WAIT_FOR"
    evidence_kind: str = "OBSERVED"  # "OBSERVED" | "INFERRED"
    channel_id: int | None = None
    timestamp_ns: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "src_node": self.src_node,
            "dst_node": self.dst_node,
            "relation": self.relation,
            "evidence_kind": self.evidence_kind,
            "channel_id": self.channel_id,
            "timestamp_ns": self.timestamp_ns,
        }


@dataclass(frozen=True)
class DeadlockCandidate:
    cycle_nodes: tuple[str, ...]
    edges: tuple[IpcEdge, ...]
    confidence: str  # "OBSERVED_CYCLE" | "INFERRED_CYCLE"
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "cycle_nodes": list(self.cycle_nodes),
            "edges": [e.to_dict() for e in self.edges],
            "confidence": self.confidence,
            "explanation": self.explanation,
        }


@dataclass
class IpcAnalysisReport:
    nodes: list[str]
    edges: list[IpcEdge]
    deadlock_candidates: list[DeadlockCandidate] = field(default_factory=list)
    disclaimer: str = (
        "Candidate deadlocks are computed via Tarjan SCC strictly over observable wait-for edges. "
        "Transient stalls, external I/O waits, or unobserved kernel locks are outside this model."
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "deadlock_detected": len(self.deadlock_candidates) > 0,
            "deadlock_candidates": [c.to_dict() for c in self.deadlock_candidates],
            "nodes": self.nodes,
            "edges": [e.to_dict() for e in self.edges],
            "disclaimer": self.disclaimer,
        }


def tarjan_scc(nodes: list[str], adj: dict[str, list[str]]) -> list[list[str]]:
    """Deterministic Tarjan strongly connected components algorithm."""
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    sccs: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index
        indices[v] = index
        lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)

        for w in sorted(adj.get(v, ())):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])

        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            sccs.append(sorted(comp))

    for n in sorted(nodes):
        if n not in indices:
            strongconnect(n)
    return sccs


def analyze_ipc_topology(edges: list[IpcEdge]) -> IpcAnalysisReport:
    """Build IPC topology and detect observable wait-for cycles using Tarjan SCC."""
    node_set: set[str] = set()
    wait_adj: dict[str, list[str]] = {}
    wait_edges: list[IpcEdge] = []

    for e in edges:
        node_set.add(e.src_node)
        node_set.add(e.dst_node)
        if e.relation in ("WAIT_FOR", "MSG_SEND") and e.evidence_kind == "OBSERVED":
            wait_adj.setdefault(e.src_node, []).append(e.dst_node)
            wait_edges.append(e)

    nodes = sorted(node_set)
    sccs = tarjan_scc(nodes, wait_adj)
    candidates: list[DeadlockCandidate] = []
    for comp in sccs:
        comp_set = set(comp)
        internal = [e for e in wait_edges if e.src_node in comp_set and e.dst_node in comp_set]
        has_cycle = len(comp) > 1 or any(e.src_node == e.dst_node for e in internal)
        if has_cycle and internal:
            candidates.append(
                DeadlockCandidate(
                    cycle_nodes=tuple(comp),
                    edges=tuple(internal),
                    confidence="OBSERVED_CYCLE",
                    explanation=(
                        f"Observed wait-for SCC involving {len(comp)} participant(s): "
                        + " <-> ".join(comp)
                    ),
                )
            )

    return IpcAnalysisReport(nodes=nodes, edges=list(edges), deadlock_candidates=candidates)


def build_demo_scenarios() -> dict[str, list[IpcEdge]]:
    """Reproducible IPC scenarios: healthy request/reply, circular MsgSend deadlock, missing reply."""
    return {
        "healthy_request_reply": [
            IpcEdge("client_a", "server_b", "MSG_SEND", "OBSERVED", channel_id=1, timestamp_ns=1000),
            IpcEdge("server_b", "client_a", "MSG_REPLY", "OBSERVED", channel_id=1, timestamp_ns=1250),
        ],
        "circular_msgsend_deadlock": [
            IpcEdge("svc_a:tid1", "svc_b:tid1", "WAIT_FOR", "OBSERVED", channel_id=10, timestamp_ns=2000),
            IpcEdge("svc_b:tid1", "svc_a:tid1", "WAIT_FOR", "OBSERVED", channel_id=11, timestamp_ns=2050),
        ],
        "missing_reply_stall": [
            IpcEdge("client_c:tid1", "server_d:tid1", "WAIT_FOR", "OBSERVED", channel_id=20, timestamp_ns=3000),
        ],
    }


__all__ = [
    "IpcEdge",
    "DeadlockCandidate",
    "IpcAnalysisReport",
    "tarjan_scc",
    "analyze_ipc_topology",
    "build_demo_scenarios",
    "extract_ipc_from_qnx_log",
]


def extract_ipc_from_qnx_log(log_path: str | Path) -> IpcAnalysisReport:
    """Build an observed QNX 8.0 IPC & transition topology directly from live KPROBE_JSON + SECPOLEV_JSON logs."""
    from pathlib import Path as _Path
    from secpol_audit.blast import parse_blast_log_text

    lp = _Path(log_path)
    text = lp.read_text(encoding="utf-8", errors="replace")
    kprobes, parsed_events = parse_blast_log_text(text, str(lp))
    edges: list[IpcEdge] = []

    # Map real kernel-observed channel_connect and settypeid edges by PID
    ev_by_pid: dict[int, list] = {}
    if parsed_events is not None:
        for ev in parsed_events.events:
            if ev.pid:
                ev_by_pid.setdefault(ev.pid, []).append(ev)

    for kp in kprobes:
        if kp.op not in ("channel_connect", "settypeid"):
            continue
        rel = "MSG_SEND" if kp.op == "channel_connect" else "TRANSITION"
        ts_ns = None
        if kp.pid and kp.pid in ev_by_pid:
            ts_ns = ev_by_pid[kp.pid][0].ts_ns
        edges.append(
            IpcEdge(
                src_node=f"{kp.origin}:pid={kp.pid}",
                dst_node=kp.target,
                relation=rel,
                evidence_kind="OBSERVED",
                channel_id=kp.target_id,
                timestamp_ns=ts_ns,
            )
        )
    rep = analyze_ipc_topology(edges)
    rep.disclaimer = (
        f"Observed QNX 8.0 kernel IPC & transition edges extracted directly from '{lp.name}' "
        f"({len(edges)} kernel-observed operations). Tarjan SCC runs strictly on observed wait/send edges."
    )
    return rep
