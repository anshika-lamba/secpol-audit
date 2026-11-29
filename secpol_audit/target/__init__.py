"""Target profiles, transport adapters, and live/mock QNX 8.0 observability (Part D)."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class TargetProfile:
    name: str
    transport: str  # "qemu_x86_64" | "qemu_arm64" | "ssh" | "serial" | "mock"
    arch: str = "x86_64"
    qnx_version: str = "QNX Neutrino 8.0"
    host: str | None = None
    port: int | None = None
    serial_device: str | None = None
    baud_rate: int = 115200
    timeout_sec: float = 10.0
    read_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "transport": self.transport,
            "arch": self.arch,
            "qnx_version": self.qnx_version,
            "host": self.host,
            "port": self.port,
            "serial_device": self.serial_device,
            "timeout_sec": self.timeout_sec,
            "read_only": self.read_only,
        }


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str
    args: str = ""
    ppid: int | None = None
    secpol_type: str | None = None
    threads: int | None = None
    priority: int | None = None
    scheduling: str | None = None
    state: str | None = None
    memory_kb: int | None = None  # None = unsupported/unobserved (distinct from 0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "name": self.name,
            "args": self.args,
            "ppid": self.ppid,
            "secpol_type": self.secpol_type,
            "threads": self.threads,
            "priority": self.priority,
            "scheduling": self.scheduling,
            "state": self.state,
            "memory_kb": self.memory_kb,
        }


@dataclass(frozen=True)
class Slog2Record:
    timestamp: str
    severity: str
    process: str
    pid: int | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "severity": self.severity,
            "process": self.process,
            "pid": self.pid,
            "message": self.message,
        }


@dataclass
class SystemSnapshot:
    target_name: str
    transport: str
    evidence_level: str  # "MOCK" | "QEMU_LOG" | "LIVE_SSH" | "LIVE_SERIAL"
    captured_at_utc: str
    qnx_version: str
    arch: str
    processes: list[ProcessInfo] = field(default_factory=list)
    slog2_events: list[Slog2Record] = field(default_factory=list)
    cpu_percent: float | None = None  # None = not observable on transport
    memory_free_kb: int | None = None
    uptime_sec: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_name": self.target_name,
            "transport": self.transport,
            "evidence_level": self.evidence_level,
            "captured_at_utc": self.captured_at_utc,
            "qnx_version": self.qnx_version,
            "arch": self.arch,
            "process_count": len(self.processes),
            "cpu_percent": self.cpu_percent,
            "memory_free_kb": self.memory_free_kb,
            "uptime_sec": self.uptime_sec,
            "processes": [p.to_dict() for p in self.processes],
            "slog2_events": [s.to_dict() for s in self.slog2_events],
        }


_PIDIN_AN_RE = re.compile(r"^\s*(\d+)\s+(\S+)\s*(.*)$")
_SLOG2_RE = re.compile(
    r"^\s*([A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\.\d+|\d+\.\d+)\s+(\S+)\.(\d+)\s+(\S+)\s+(.*)$"
)


def parse_pidin_output(text: str) -> list[ProcessInfo]:
    """Parse `pidin -f a_n` or `pidin -f a_n_T` output without fabricating missing fields."""
    procs: list[ProcessInfo] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.lower().startswith("pid") or line.startswith("==="):
            continue
        m = _PIDIN_AN_RE.match(line)
        if not m:
            continue
        pid = int(m.group(1))
        name = m.group(2)
        rest = m.group(3).strip()
        secpol_type = rest if rest and rest.endswith("_t") else None
        procs.append(ProcessInfo(pid=pid, name=name, secpol_type=secpol_type))
    return procs


def parse_slog2info_output(
    text: str,
    *,
    severity_filter: str | None = None,
    process_filter: str | None = None,
    query: str | None = None,
    max_records: int = 200,
) -> list[Slog2Record]:
    """Parse `slog2info` lines with optional severity/process/text filters."""
    records: list[Slog2Record] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = _SLOG2_RE.match(line)
        if m:
            rec = Slog2Record(
                timestamp=m.group(1),
                process=m.group(2),
                pid=int(m.group(3)),
                severity=m.group(4).upper(),
                message=m.group(5),
            )
        else:
            rec = Slog2Record(
                timestamp="",
                process="unknown",
                pid=None,
                severity="INFO",
                message=line,
            )
        if severity_filter and rec.severity != severity_filter.upper():
            continue
        if process_filter and process_filter.lower() not in rec.process.lower():
            continue
        if query and query.lower() not in rec.message.lower():
            continue
        records.append(rec)
        if len(records) >= max_records:
            break
    return records


def inspect_mock_target(profile: TargetProfile | None = None) -> SystemSnapshot:
    """Return a clearly labeled deterministic MOCK target snapshot for offline dev & testing."""
    prof = profile or TargetProfile(name="local-mock", transport="mock")
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return SystemSnapshot(
        target_name=prof.name,
        transport=prof.transport,
        evidence_level="MOCK",
        captured_at_utc=ts,
        qnx_version=prof.qnx_version,
        arch=prof.arch,
        processes=[
            ProcessInfo(pid=1, name="procnto-smp-instr", secpol_type="procnto_t", threads=6, priority=255, scheduling="FIFO", state="READY"),
            ProcessInfo(pid=4098, name="secpol_sentry", secpol_type="secpol_sentry_t", threads=3, priority=10, scheduling="RR", state="RECEIVE"),
            ProcessInfo(pid=8195, name="can_server", secpol_type="can_hal_t", threads=2, priority=20, scheduling="FIFO", state="RECEIVE"),
            ProcessInfo(pid=16388, name="ivi_ui", secpol_type="ivi_ui_t", threads=1, priority=10, scheduling="RR", state="REPLY"),
            ProcessInfo(pid=20485, name="diag_helper", secpol_type="diag_helper_t", threads=1, priority=10, scheduling="RR", state="SEND"),
        ],
        slog2_events=[
            Slog2Record(timestamp="Nov 29 02:34:01.001", severity="INFO", process="secpol_sentry", pid=4098, message="SENTRY_READY path=/dev/secpol_sentry"),
            Slog2Record(timestamp="Nov 29 02:34:01.142", severity="WARN", process="ivi_ui", pid=16388, message="Attempted transition ivi_ui_t -> diag_helper_t"),
        ],
        cpu_percent=None,  # Explicitly None: mock does not fabricate CPU telemetry
        memory_free_kb=None,
        uptime_sec=None,
    )


def run_ssh_readonly_command(
    profile: TargetProfile,
    argv_remote: list[str],
    *,
    allowlist: frozenset[str] = frozenset({"pidin", "slog2info", "uname"}),
) -> subprocess.CompletedProcess[str]:
    """Execute an allowlisted read-only command over SSH with shell=False and bounded timeout."""
    if profile.transport != "ssh" or not profile.host:
        raise ValueError("SSH transport requires transport='ssh' and a non-empty host")
    if not argv_remote or argv_remote[0] not in allowlist:
        raise PermissionError(f"Command '{argv_remote[0] if argv_remote else ''}' is not in the read-only allowlist")
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={int(max(1, profile.timeout_sec))}",
    ]
    if profile.port:
        cmd.extend(["-p", str(profile.port)])
    cmd.append(profile.host)
    cmd.extend(argv_remote)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=profile.timeout_sec, shell=False, check=False)


DEFAULT_PROFILES: dict[str, TargetProfile] = {
    "local-mock": TargetProfile(name="local-mock", transport="mock", arch="x86_64"),
    "qemu-x86_64": TargetProfile(name="qemu-x86_64", transport="qemu_x86_64", arch="x86_64"),
    "qemu-arm64": TargetProfile(name="qemu-arm64", transport="qemu_arm64", arch="aarch64"),
}

__all__ = [
    "TargetProfile",
    "ProcessInfo",
    "Slog2Record",
    "SystemSnapshot",
    "DEFAULT_PROFILES",
    "parse_pidin_output",
    "parse_slog2info_output",
    "inspect_mock_target",
    "run_ssh_readonly_command",
    "inspect_qnx_qemu_log",
]


def inspect_qnx_qemu_log(log_path: str | Path, *, profile_name: str = "qemu-x86_64") -> SystemSnapshot:
    """Parse real QNX 8.0 QEMU serial capture (pidin + SECPOLEV_POLICY_ID + SECPOLEV_STATS + events)."""
    from secpol_audit.blast import _extract_kernel_policy_id
    from secpol_audit.events import parse_events_text

    lp = Path(log_path)
    text = lp.read_text(encoding="utf-8", errors="replace")

    # Extract real pidin block between === PIDIN_BEGIN === and === PIDIN_END ===
    pidin_lines: list[str] = []
    in_pidin = False
    for line in text.splitlines():
        s = line.strip()
        if s == "=== PIDIN_BEGIN ===":
            in_pidin = True
            continue
        if s == "=== PIDIN_END ===":
            in_pidin = False
            continue
        if in_pidin:
            pidin_lines.append(line)

    procs = parse_pidin_output("\n".join(pidin_lines))
    ev_log = parse_events_text(text, str(lp))
    policy_id = _extract_kernel_policy_id(text)

    # Enrich process security types from real kernel SECPOLEV_JSON events by PID
    pid_to_type: dict[int, str] = {}
    for ev in ev_log.events:
        if ev.pid and ev.type:
            pid_to_type[ev.pid] = ev.type

    enriched: list[ProcessInfo] = []
    seen_pids: set[int] = set()
    for pr in procs:
        seen_pids.add(pr.pid)
        enriched.append(
            ProcessInfo(
                pid=pr.pid,
                name=pr.name,
                secpol_type=pr.secpol_type or pid_to_type.get(pr.pid),
                state="OBSERVED_IN_PIDIN",
            )
        )
    # Include kernel-observed PIDs from SECPOLEV_JSON that spawned after pidin snapshot
    for ev in ev_log.events:
        if ev.pid and ev.pid not in seen_pids:
            seen_pids.add(ev.pid)
            enriched.append(
                ProcessInfo(
                    pid=ev.pid,
                    name=ev.proc or "unknown",
                    secpol_type=ev.type,
                    state="OBSERVED_IN_SECPOLEV",
                )
            )
    enriched.sort(key=lambda x: x.pid)

    slog_events = [
        Slog2Record(
            timestamp=str(ev.ts_ns),
            severity="WARN" if ev.verdict == "DENIED" else "INFO",
            process=ev.proc or "kernel",
            pid=ev.pid,
            message=f"{ev.verdict} {ev.kind} type={ev.type} ability={ev.ability or ev.path or ''}".strip(),
        )
        for ev in ev_log.events[:100]
    ]

    snap = SystemSnapshot(
        target_name=f"{profile_name} ({lp.name})",
        transport="qemu_x86_64",
        evidence_level="QNX8_QEMU_CAPTURE",
        captured_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        qnx_version=f"QNX Neutrino 8.0 (policy_id={policy_id})",
        arch="x86_64",
        processes=enriched,
        slog2_events=slog_events,
        cpu_percent=None,  # Explicitly unobserved in serial capture
        memory_free_kb=None,
        uptime_sec=None,
    )
    return snap
