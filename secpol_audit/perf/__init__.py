"""QNX ClockCycles / Monotonic IPC Latency Statistics Analyzer (Part F).

Reports median, p95, p99, and worst observed latency with explicit
measurement caveats. Observed maximum is NEVER labeled formal WCET.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class LatencySummary:
    benchmark_name: str
    environment: str  # e.g. "QEMU x86_64 TCG" | "Real QNX 8.0 Hardware"
    sample_count: int
    timer_resolution_ns: float
    cycles_per_sec: int | None
    min_ns: float
    median_ns: float
    p95_ns: float
    p99_ns: float
    worst_observed_ns: float
    measurement_overhead_ns: float = 0.0
    wcet_disclaimer: str = (
        "worst_observed_ns is an empirical maximum over the sampled runs, NOT formal Worst-Case Execution Time (WCET). "
        "QEMU TCG emulation introduces host-scheduling jitter and does not represent bare-metal RTOS timing."
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "benchmark_name": self.benchmark_name,
            "environment": self.environment,
            "sample_count": self.sample_count,
            "timer_resolution_ns": self.timer_resolution_ns,
            "cycles_per_sec": self.cycles_per_sec,
            "min_ns": round(self.min_ns, 3),
            "median_ns": round(self.median_ns, 3),
            "p95_ns": round(self.p95_ns, 3),
            "p99_ns": round(self.p99_ns, 3),
            "worst_observed_ns": round(self.worst_observed_ns, 3),
            "measurement_overhead_ns": round(self.measurement_overhead_ns, 3),
            "wcet_disclaimer": self.wcet_disclaimer,
        }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        raise ValueError("Cannot compute percentile of empty sample list")
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_vals[lo]
    frac = rank - lo
    return sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])


def summarize_clock_cycles(
    cycle_deltas: list[int],
    *,
    cycles_per_sec: int,
    benchmark_name: str,
    environment: str = "QEMU x86_64 TCG",
    overhead_cycles: int = 0,
) -> LatencySummary:
    """Convert raw `ClockCycles()` deltas to nanosecond latency percentiles."""
    if not cycle_deltas:
        raise ValueError("cycle_deltas must be non-empty")
    if cycles_per_sec <= 0:
        raise ValueError("cycles_per_sec must be positive")
    ns_per_cycle = 1e9 / float(cycles_per_sec)
    overhead_ns = max(0, overhead_cycles) * ns_per_cycle
    ns_vals = sorted(max(0.0, (c - overhead_cycles) * ns_per_cycle) for c in cycle_deltas)
    return LatencySummary(
        benchmark_name=benchmark_name,
        environment=environment,
        sample_count=len(ns_vals),
        timer_resolution_ns=round(ns_per_cycle, 6),
        cycles_per_sec=cycles_per_sec,
        min_ns=ns_vals[0],
        median_ns=_percentile(ns_vals, 50.0),
        p95_ns=_percentile(ns_vals, 95.0),
        p99_ns=_percentile(ns_vals, 99.0),
        worst_observed_ns=ns_vals[-1],
        measurement_overhead_ns=overhead_ns,
    )


__all__ = ["LatencySummary", "summarize_clock_cycles"]
