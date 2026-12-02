"""traceprinter ingestion, edge timing and static-policy correlation (synthetic + documented shapes)."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from secpol_audit import bench, cli, trace
from secpol_audit.parser_ifs import parse_ifs_file
from secpol_audit.parser_secpol import parse_secpol_file

ROOT = Path(__file__).resolve().parents[1]
SECPOL = ROOT / "examples/adas_12svc.secpol"
IFS = ROOT / "examples/adas_12svc.ifs"

HEADER = "TRACEPRINTER version 1.02 (SYNTHETIC TEST TRACE, NOT A REAL CAPTURE)\n -- HEADER FILE INFORMATION -- \n"


class T:
    """Tiny builder emitting lines in the documented traceprinter shapes."""

    def __init__(self) -> None:
        self.lines = [HEADER.rstrip("\n").split("\n")[0], HEADER.rstrip("\n").split("\n")[1]]
        self.t = 0x1000

    def _tick(self, step: int = 0x40) -> str:
        self.t += step
        return f"t:0x{self.t & 0xFFFFFFFF:08x}"

    def proc(self, pid: int, name: str, ppid: int = 1, cpu: int = 0) -> "T":
        self.lines += [f"{self._tick()} CPU:{cpu:02d} PROCESS :PROCCREATE_NAME",
                       f"                      ppid:{ppid}", f"                       pid:{pid}", f"                      name:{name}"]
        return self

    def run(self, cpu: int, pid: int, tid: int = 1) -> "T":
        self.lines.append(f"{self._tick()} CPU:{cpu:02d} THREAD  :THRUNNING     pid:{pid} tid:{tid} ")
        return self

    def attach(self, cpu: int, dst: int, errno: int | None = None, call_ticks: int = 0x20) -> "T":
        self.lines.append(f"{self._tick()} CPU:{cpu:02d} KER_CALL:CONNECT_ATTACH/39 nd:0 pid:{dst} chid:1 index:0 flags:0x00000000")
        if errno is None:
            self.lines.append(f"{self._tick(call_ticks)} CPU:{cpu:02d} KER_EXIT:CONNECT_ATTACH/39 coid:0x40000001 empty:0x00000000")
        else:
            self.lines.append(f"{self._tick(call_ticks)} CPU:{cpu:02d} KER_EXIT :CONNECT_ATTACH/39  ret_val:-1, errno:{errno}")
        return self

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def _world() -> T:
    return (T().proc(4100, "proc/boot/planner_svc").proc(4101, "proc/boot/can_hal").proc(4102, "proc/boot/ivi_ui").proc(4103, "proc/boot/cam_drv"))


def _analyze(t: T, **kw):
    model = trace.parse_traceprinter(t.text().splitlines(), "synthetic.txt")
    pol = parse_secpol_file(SECPOL)
    ifs = parse_ifs_file(IFS)
    rep = trace.analyze_trace(model, type_map=trace.type_map_from_ifs(ifs), permitted=trace.policy_connect_pairs(pol), **kw)
    return model, rep


def _rules(rep) -> list[str]:
    return [f["rule_id"] for f in rep["findings"]]


# --- parser on documented shapes --------------------------------------------

DOC_SNIPPET = """\
TRACEPRINTER version 1.02
t:0x4f81e320 CPU:00 CONTROL :TIME msb:0x000037b0 lsb(offset):0x4f81e014
t:0x4f82017a CPU:00 PROCESS :PROCCREATE_NAME
                      ppid:0
                       pid:1
                      name:proc/boot/procnto-smp-instr

t:0x4f823ad0 CPU:00 PROCESS :PROCCREATE_NAME
                      ppid:1
                       pid:2
                      name:sbin/tinit
t:0x4f823f38 CPU:00 THREAD  :THCREATE      pid:2 tid:1
t:0x4f854910 CPU:00 KER_EXIT:TRACE_EVENT/01 ret_val:0x00000000 empty:0x00000000
t:0x4f865c34 CPU:00 KER_CALL:CONNECT_SERVER_INFO/41 pid:0 coid:0x00000000
t:0x4f8697d3 CPU:00 INT_ENTR:0x00000000 (0)       IP:0xf008433e
"""


def test_documented_line_shapes_are_recognized() -> None:
    m = trace.parse_traceprinter(DOC_SNIPPET.splitlines(), "doc")
    assert m.names == {1: "proc/boot/procnto-smp-instr", 2: "sbin/tinit"}
    assert m.ppid == {1: 0, 2: 1}
    assert m.lines_unrecognized == 0, m.first_unrecognized
    assert m.attempts == [], "CONNECT_SERVER_INFO is not ConnectAttach"


def test_garbage_is_counted_not_fatal() -> None:
    m = trace.parse_traceprinter(["hello", "t:zz CPU:", "\x00\x01", "t:0x10 CPU:00 THREAD :THRUNNING pid:1 tid:1"], "g")
    assert m.lines_unrecognized == 3 and m.lines_recognized == 1


# --- reconstruction ---------------------------------------------------------


def test_edges_outcomes_and_call_latency() -> None:
    t = _world()
    t.run(0, 4100).attach(0, 4101).attach(0, 4101, call_ticks=0x80)
    t.run(0, 4102).attach(0, 4101, errno=1)
    model, rep = _analyze(t)
    edges = {(e["src"], e["dst"]): e for e in rep["edges"]}
    pl = edges[("planner_svc", "can_hal")]
    assert pl["attempts"] == 2 and pl["ok"] == 2 and pl["policy"] == "permitted"
    assert pl["max_call_ticks"] == 0x80 and pl["median_call_ticks"] == (0x20 + 0x80) / 2
    iv = edges[("ivi_ui", "can_hal")]
    assert iv["denied"] == 1 and iv["policy"] == "not-granted"
    assert model.unmatched_enter == 0 and model.unmatched_exit == 0


def test_cpu_attribution_with_interleaved_cpus() -> None:
    t = _world()
    t.run(0, 4100).run(1, 4103)
    t.attach(0, 4101)  # cpu0 is planner_svc
    t.attach(1, 4101)  # cpu1 is cam_drv
    _, rep = _analyze(t)
    assert {(e["src"], e["dst"]) for e in rep["edges"]} == {("planner_svc", "can_hal"), ("cam_drv", "can_hal")}


def test_tick_wrap_keeps_time_monotonic() -> None:
    t = _world()
    t.t = 0xFFFFFF00
    t.run(0, 4100).attach(0, 4101).attach(0, 4101).attach(0, 4101)
    model, rep = _analyze(t)
    assert model.tick_wraps == 1
    e = rep["edges"][0]
    assert e["median_interval"] > 0 and rep["stats"]["duration_ticks"] > 0


# --- correlation with the static policy -------------------------------------


def test_consistent_trace_has_no_failing_findings() -> None:
    t = _world()
    t.run(0, 4100).attach(0, 4101).attach(0, 4101)
    t.run(0, 4102).attach(0, 4101, errno=1)  # refused, and the policy does not grant it: as designed
    _, rep = _analyze(t)
    assert not [f for f in rep["findings"] if f["severity"] in trace._FAIL], rep["findings"]


def test_kernel_allowed_what_the_policy_does_not_grant() -> None:
    t = _world()
    t.run(0, 4102).attach(0, 4101)  # ivi_ui -> can_hal succeeded
    _, rep = _analyze(t)
    assert "TRACE_UNEXPLAINED_SUCCESS" in _rules(rep)
    f = next(f for f in rep["findings"] if f["rule_id"] == "TRACE_UNEXPLAINED_SUCCESS")
    assert f["severity"] == "HIGH" and f["location"]["line"] > 1


def test_kernel_refused_what_the_policy_grants() -> None:
    t = _world()
    t.run(0, 4100).attach(0, 4101, errno=1)  # planner_svc -> can_hal refused
    _, rep = _analyze(t)
    assert "TRACE_UNEXPLAINED_DENIAL" in _rules(rep)


def test_denial_storm_threshold() -> None:
    t = _world()
    t.run(0, 4102)
    for _ in range(6):
        t.attach(0, 4101, errno=1)
    _, rep = _analyze(t, storm_threshold=5)
    assert "TRACE_DENIAL_STORM" in _rules(rep)
    _, quiet = _analyze(t, storm_threshold=10)
    assert "TRACE_DENIAL_STORM" not in _rules(quiet)


def test_non_eperm_errors_are_not_counted_as_denials() -> None:
    t = _world()
    t.run(0, 4100).attach(0, 4101, errno=2)  # ENOENT
    _, rep = _analyze(t)
    e = rep["edges"][0]
    assert e["denied"] == 0 and e["other_errors"] == 1
    assert "TRACE_UNEXPLAINED_DENIAL" not in _rules(rep)


def test_unmapped_processes_are_reported_not_guessed() -> None:
    t = T().proc(5000, "usr/bin/mystery").proc(4101, "proc/boot/can_hal")
    t.run(0, 5000).attach(0, 4101)
    _, rep = _analyze(t)
    assert "TRACE_UNMAPPED_PROCESS" in _rules(rep)
    assert rep["edges"][0]["policy"] == "unknown"
    assert "TRACE_UNEXPLAINED_SUCCESS" not in _rules(rep)


# --- fail closed ------------------------------------------------------------


def test_no_connect_events_is_never_a_pass() -> None:
    _, rep = _analyze(_world())
    assert "TRACE_NO_EVIDENCE" in _rules(rep)


def test_lost_events_are_flagged() -> None:
    t = _world()
    t.run(0, 4100).attach(0, 4101)
    t.lines.append(f"{t._tick()} CPU:00 KER_CALL:CONNECT_ATTACH/39 nd:0 pid:4101 chid:1 index:0 flags:0x0")  # no exit
    _, rep = _analyze(t)
    assert "TRACE_PARSE_QUALITY" in _rules(rep)


def test_orphan_exit_is_flagged() -> None:
    t = _world()
    t.run(0, 4100)
    t.lines.append(f"{t._tick()} CPU:00 KER_EXIT:CONNECT_ATTACH/39 coid:0x40000001 empty:0x0")
    _, rep = _analyze(t)
    assert "TRACE_PARSE_QUALITY" in _rules(rep) and rep["stats"]["unmatched_exit"] == 1


def test_parser_never_raises_on_mutated_traces() -> None:
    t = _world()
    t.run(0, 4100).attach(0, 4101).attach(0, 4101, errno=1)
    base = t.text()
    rng = random.Random(5)
    for _ in range(400):
        model = trace.parse_traceprinter(bench.mutate(base, rng).splitlines(), "fuzz")
        trace.analyze_trace(model, type_map={"can_hal": "can_hal_t"}, permitted=set())


# --- CLI --------------------------------------------------------------------


def _write(tmp_path: Path, t: T) -> Path:
    p = tmp_path / "trace.txt"
    p.write_text(t.text())
    return p


def test_cli_exit_codes_and_json(tmp_path, capsys) -> None:
    ok = _world().run(0, 4100).attach(0, 4101)
    p = _write(tmp_path, ok)
    assert cli.main(["trace", str(p), "--secpol", str(SECPOL), "--ifs", str(IFS)]) == 0
    assert "planner_svc -> can_hal" in capsys.readouterr().out
    bad = _world().run(0, 4102).attach(0, 4101)
    pb = _write(tmp_path, bad)
    assert cli.main(["trace", str(pb), "--secpol", str(SECPOL), "--ifs", str(IFS), "--format", "json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["schema"] == trace.TRACE_SCHEMA and any(f["rule_id"] == "TRACE_UNEXPLAINED_SUCCESS" for f in doc["findings"])


def test_cli_type_map_and_errors(tmp_path, capsys) -> None:
    p = _write(tmp_path, _world().run(0, 4102).attach(0, 4101))
    assert cli.main(["trace", str(p), "--secpol", str(SECPOL), "--type-map", "ivi_ui=ivi_ui_t", "--type-map", "can_hal=can_hal_t"]) == 1
    capsys.readouterr()
    assert cli.main(["trace", str(p), "--type-map", "broken"]) == 2
    assert cli.main(["trace", str(tmp_path / "missing.txt")]) == 2


def test_cli_converts_ticks_when_cycles_per_sec_given(tmp_path, capsys) -> None:
    p = _write(tmp_path, _world().run(0, 4100).attach(0, 4101).attach(0, 4101))
    cli.main(["trace", str(p), "--cycles-per-sec", "1000000000"])
    assert "us" in capsys.readouterr().out
