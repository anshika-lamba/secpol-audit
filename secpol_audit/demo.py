"""``secpol-audit demo``: a single-command tour that needs no QNX SDK.

Each step runs the real analyzer on files shipped in this repository and prints what it
established **and what it did not**. Nothing here is mocked: replayed evidence is the
committed historical Run 48 replay fixture, verified against its bundled manifest. The repository's
current canonical capture pointer is maintained separately in the root ``evidence/MANIFEST.json``.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
import json
import lzma
import re
import sys
import zlib
import shutil
import tempfile
from importlib import resources
from collections import Counter
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from secpol_audit import bench
from secpol_audit.blast import analyze_blast, load_expected_probes_manifest
from secpol_audit.checks import run_all_checks
from secpol_audit.equiv import compare_policies
from secpol_audit.parser_ifs import parse_ifs_file
from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.paths import analyze_paths
from secpol_audit.remediate import remediate_policy_text

_MARKERS = ("examples/adas_12svc.secpol", "evidence/MANIFEST.json", "qnx_demo/mutants")
_BUNDLE_FILES = (
    "examples/adas_12svc.secpol", "examples/adas_12svc.ifs",
    "qnx_demo/mutants/M3_2hop_escalate.secpol", "qnx_demo/mutants/M3_fixed.secpol",
    "qnx_demo/mutants/M3_blast_escalate.secpol", "qnx_demo/mutants/M0_blast_clean.secpol",
    "qnx_demo/build_blast.ifs.in", "qnx_demo/blast_expected_probes.json",
    "qnx_demo/build/M3_engine_fixed.secpol", "evidence/MANIFEST.json",
    "evidence/run_48/ARTIFACT_INDEX.json", "evidence/run_48/indexed-logs.tar.xz",
)


def find_root(explicit: str | None = None) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    else:
        cwd = Path.cwd()
        candidates += [cwd, *cwd.parents, Path(__file__).resolve().parent.parent]
    for c in candidates:
        if all((c / m).exists() for m in _MARKERS):
            return c
    return None


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate keys instead of silently accepting the last value."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _load_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_unique_json_object,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _safe_evidence_file(evidence: Path, rel: str) -> Path:
    """Resolve a canonical evidence-relative path without traversal or symlinks."""
    if not isinstance(rel, str) or not rel or "\\" in rel or "\x00" in rel:
        raise ValueError(f"unsafe evidence path: {rel!r}")
    parts = rel.split("/")
    posix_path = PurePosixPath(rel)
    windows_path = PureWindowsPath(rel)
    if (
        posix_path.is_absolute()
        or windows_path.is_absolute()
        or windows_path.drive
        or any(part in ("", ".", "..") for part in parts)
    ):
        raise ValueError(f"unsafe evidence path: {rel!r}")
    if evidence.is_symlink():
        raise ValueError("evidence directory must not be a symlink")
    try:
        base = evidence.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"evidence directory is unavailable: {exc}") from exc
    if not base.is_dir():
        raise ValueError("evidence path is not a directory")
    candidate = base
    for part in parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise ValueError(f"symlinked evidence path is not allowed: {rel}")
    try:
        resolved = candidate.resolve(strict=False)
        resolved.relative_to(base)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError(f"evidence path escapes evidence directory: {rel}") from exc
    return candidate


class Step:
    def __init__(self, title: str) -> None:
        self.title = title
        self.lines: list[str] = []
        self.ok = True
        self.data: dict[str, Any] = {}

    def add(self, line: str) -> None:
        self.lines.append(line)

    def fail(self, line: str) -> None:
        self.ok = False
        self.lines.append("FAIL: " + line)


def step_static(root: Path) -> Step:
    s = Step("1. Static audit: policy + boot wiring (examples/adas_12svc)")
    pol = parse_secpol_file(root / "examples/adas_12svc.secpol")
    ifs = parse_ifs_file(root / "examples/adas_12svc.ifs")
    findings, res = run_all_checks(pol, ifs=ifs, include_paths=True)
    counts = Counter(f.rule_id for f in findings)
    s.add(f"{len(pol.types)} types, {len(findings)} findings: " + ", ".join(f"{k}x{v}" for k, v in sorted(counts.items())))
    for f in findings[:4]:
        loc = f.span.format_loc().replace(str(root) + "/", "") if f.span else "-"
        s.add(f"  {f.severity.value:<8} {f.rule_id}  {loc}")
    s.add("Established: the planted flaws are found, each with a source location.")
    s.add("Not established: that any flaw is exploitable on a target (see step 5).")
    s.data = {"findings": dict(counts), "chains": len(res.escalation_paths)}
    if not findings:
        s.fail("expected the planted flaws to be reported")
    return s


def step_path(root: Path) -> Step:
    s = Step("2. Multi-hop escalation: what secpolcompile accepts but should not")
    pol = parse_secpol_file(root / "qnx_demo/mutants/M3_2hop_escalate.secpol")
    res = analyze_paths(pol)
    for p in res.escalation_paths:
        s.add(f"{p.hops}-hop chain: {p.chain_str()}")
        s.add(f"  gains: {', '.join(p.sink_reasons)}")
    s.add("Established: a transitive path exists in the policy graph (static).")
    s.add("Not established: that a process traversed it (that is the QEMU evidence in step 5).")
    s.data = {"chains": [p.chain_str() for p in res.escalation_paths]}
    expected_paths = {
        ("ivi_ui_t", "diag_helper_t"),
        ("ivi_ui_t", "diag_helper_t", "can_hal_t"),
    }
    actual_paths = {tuple(path.nodes) for path in res.escalation_paths}
    if actual_paths != expected_paths:
        s.fail(
            "expected the documented one-hop helper reach and two-hop CAN-HAL path; "
            f"found {[path.chain_str() for path in res.escalation_paths]}"
        )
    return s


def step_fix(root: Path) -> Step:
    s = Step("3. Minimum-cut remediation preview")
    src = root / "qnx_demo/mutants/M3_2hop_escalate.secpol"
    r = remediate_policy_text(src.read_text(encoding="utf-8"), str(src))
    for c in r.cut_edges:
        s.add(f"CUT {c.source} -> {c.target}  [{','.join(c.kinds)}] weight={c.weight}")
    for p in r.pruned_gain_priv:
        s.add(f"PRUNE orphaned gain_priv on {p.subject}: {','.join(p.removed_args)}")
    s.add(f"chains {r.before_chains} -> {r.after_chains}; review edges preserved: {r.preserved_review_edges}")
    s.add("Established: re-parsing the rewritten policy finds 0 chains (host analysis).")
    s.add("Not established: that the rewritten policy compiles or behaves on QNX (see step 6).")
    s.data = {"cut": [(c.source, c.target) for c in r.cut_edges], "after_chains": r.after_chains}
    if r.after_chains != 0:
        s.fail("remediation left escalation chains")
    return s


def step_oracle(quick: bool) -> Step:
    s = Step("4. Is the analyzer itself right? Independent-oracle benchmark")
    if quick:
        s.add("skipped (--quick). Run `secpol-audit bench` for the full differential test.")
        return s
    rep = bench.run_benchmark(seed=1, cases=150, fuzz_rounds=200, cli_rounds=24, corpus_dir=None)
    d, r, f = rep["detection"], rep["remediation"], rep["fuzz"]
    s.add(f"detection  precision={d['precision']:.3f} recall={d['recall']:.3f} over {d['oracle_escalating_pairs']} escalating pairs")
    s.add(f"remediation sound {r['sound_after_rewrite']}/{r['policies_with_escalation']}, optimal {r['optimal']}/{r['optimality_checked']}, collateral {r['policies_with_collateral_removal']}")
    s.add(f"fuzz        {f['secpol']['total'] + f['ifs']['total'] + f['cli']['total']} corrupted inputs, unhandled crashes: "
          f"{f['secpol']['unhandled'] + f['ifs']['unhandled'] + f['cli']['unhandled']}")
    s.add("Established: agreement with an independent re-implementation on generated policies.")
    s.add("Not established: agreement with QNX, or coverage of constructs the generator never emits.")
    s.data = {"verdict": rep["verdict"]}
    if rep["verdict"] != "PASS":
        s.fail("benchmark disagreed with the oracle; run `secpol-audit bench` for details")
    return s


def _run48_log_path(evidence: Path, rel: str) -> Path:
    # The canonical artifact index stores top-level QEMU serial logs by basename;
    # nested fixture logs retain their evidence-relative paths.
    if not isinstance(rel, str) or not rel:
        raise ValueError(f"unsafe evidence path: {rel!r}")
    parts = rel.split("/")
    if len(parts) == 1:
        rel = f"qemu_logs/{rel}"
    return _safe_evidence_file(evidence, rel)


def _read_indexed_log(evidence: Path, rel: str, expected_sha256: str) -> bytes:
    """Return the exact indexed log bytes from a raw, gzip, or Run 48 archive copy."""
    path = _run48_log_path(evidence, rel)

    if path.is_file():
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() == expected_sha256:
            return raw

    compressed = Path(f"{path}.gz")
    if compressed.is_symlink():
        raise ValueError(f"symlinked compressed evidence path is not allowed: {rel}")
    if compressed.is_file():
        try:
            raw = gzip.decompress(compressed.read_bytes())
        except (OSError, EOFError, zlib.error) as exc:
            raise ValueError(f"compressed evidence log is invalid: {rel}") from exc
        if hashlib.sha256(raw).hexdigest() == expected_sha256:
            return raw

    archive_path = _safe_evidence_file(evidence, "run_48/indexed-logs.tar.xz")
    if archive_path.is_symlink() or not archive_path.is_file():
        raise ValueError(f"no canonical archived representation found for {rel}")
    archive_size = archive_path.stat().st_size
    if archive_size > 2 * 1024 * 1024:
        raise ValueError("Run 48 indexed-log archive exceeds the 2 MiB safety limit")
    try:
        archive_rel = path.relative_to(evidence.resolve(strict=True)).as_posix()
        accepted_names = {rel, archive_rel}
        with tarfile.open(fileobj=io.BytesIO(archive_path.read_bytes()), mode="r:xz") as archive:
            matches = [
                member for member in archive.getmembers() if member.name in accepted_names
            ]
            if len(matches) != 1 or not matches[0].isreg():
                raise ValueError(
                    "Run 48 archive must contain exactly one regular file for "
                    f"{rel} (accepted path: {archive_rel})"
                )
            member = matches[0]
            if member.size < 0 or member.size > 16 * 1024 * 1024:
                raise ValueError(f"archived evidence member has an invalid size: {rel}")
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError(f"could not read archived evidence member: {rel}")
            raw = stream.read(16 * 1024 * 1024 + 1)
    except (OSError, EOFError, lzma.LZMAError, tarfile.TarError) as exc:
        raise ValueError(f"Run 48 indexed-log archive is invalid: {exc}") from exc
    if len(raw) != member.size or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError(f"Run 48 archived evidence digest mismatch: {rel}")
    return raw




def _run48_fixture_root(root: Path, *, require_manifest: bool) -> Path:
    """Locate the immutable Run 48 replay fixture without confusing it with root Run 52."""
    bundled = Path(__file__).resolve().parent / "assets" / "demo_bundle"
    for candidate in (root, bundled):
        evidence = candidate / "evidence"
        index_path = evidence / "run_48" / "ARTIFACT_INDEX.json"
        if not index_path.is_file():
            continue
        manifest_path = evidence / "MANIFEST.json"
        if manifest_path.is_file():
            manifest = _load_json_object(manifest_path, "Run 48 replay manifest")
            canonical = manifest.get("canonical_capture")
            if isinstance(canonical, dict) and canonical.get("capture_id") == "run_48":
                return candidate
            continue
        if not require_manifest:
            return candidate
    raise ValueError("historical Run 48 replay fixture and its indexed archive are unavailable")


def verify_run48_evidence(root: Path) -> tuple[int, list[str]]:
    """Verify the schema-v3 pointer, canonical Run 48 index, and every indexed log."""
    evidence = root / "evidence"
    manifest_path = _safe_evidence_file(evidence, "MANIFEST.json")
    manifest = _load_json_object(manifest_path, "evidence/MANIFEST.json")
    if manifest.get("schema_version") != 3:
        raise ValueError("expected evidence/MANIFEST.json schema_version 3")
    canonical = manifest.get("canonical_capture")
    if not isinstance(canonical, dict) or canonical.get("capture_id") != "run_48":
        raise ValueError("root manifest does not identify canonical capture run_48")
    index_rel = canonical.get("index_path")
    index_digest = canonical.get("index_sha256")
    if not isinstance(index_rel, str) or not isinstance(index_digest, str):
        raise ValueError("canonical index path or SHA-256 is missing")
    if re.fullmatch(r"[0-9a-fA-F]{64}", index_digest) is None:
        raise ValueError("canonical index SHA-256 is malformed")
    index_path = _safe_evidence_file(evidence, index_rel)
    if not index_path.is_file() or _sha256(index_path) != index_digest:
        raise ValueError("canonical Run 48 artifact index is missing or has a SHA-256 mismatch")
    index = _load_json_object(index_path, "canonical Run 48 artifact index")
    if index.get("schema_version") != 1:
        raise ValueError("expected canonical Run 48 artifact index schema_version 1")
    if index.get("capture_id") != "run_48":
        raise ValueError("artifact index capture_id is not run_48")
    logs = index.get("evidence_logs_sha256")
    if not isinstance(logs, dict) or not logs:
        raise ValueError("canonical artifact index has no evidence_logs_sha256 entries")
    bad: list[str] = []
    for rel, digest in sorted(logs.items()):
        if (
            not isinstance(rel, str)
            or not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None
        ):
            bad.append(str(rel))
            continue
        try:
            raw_log = _read_indexed_log(evidence, rel, digest)
        except (OSError, ValueError):
            bad.append(rel)
            continue
        if hashlib.sha256(raw_log).hexdigest() != digest:
            bad.append(rel)
    return len(logs), bad


def step_evidence(root: Path) -> Step:
    s = Step("5. Replay the packaged historical QNX 8.0 QEMU evidence (no SDK needed)")
    try:
        fixture_root = _run48_fixture_root(root, require_manifest=True)
        total, bad = verify_run48_evidence(fixture_root)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        s.fail(f"historical Run 48 replay manifest validation failed: {exc}")
        return s
    s.add(f"Run 48 manifest: {total - len(bad)}/{total} indexed log hashes match (SHA-256; historical replay fixture)")
    if bad:
        s.fail("hash mismatch or missing: " + ", ".join(bad))
    evidence = fixture_root / "evidence"
    index_path = _safe_evidence_file(evidence, "run_48/ARTIFACT_INDEX.json")
    index = _load_json_object(index_path, "Run 48 replay artifact index")
    indexed_hashes = index.get("evidence_logs_sha256", {})
    cases = (
        ("M3 vulnerable (independent edge probes)", "M3_blast_escalate", "blast/M3_blast_escalate.log"),
        ("M0 clean (independent edge probes)", "M0_blast_clean", "blast/M0_blast_clean.log"),
    )
    manifest = fixture_root / "qnx_demo/blast_expected_probes.json"
    for label, name, rel in cases:
        pol_path = fixture_root / f"qnx_demo/mutants/{name}.secpol"
        pol = parse_secpol_file(pol_path)
        ifs = parse_ifs_file(fixture_root / "qnx_demo/build_blast.ifs.in")
        specs = load_expected_probes_manifest(manifest, policy=pol, ifs=ifs)
        digest = indexed_hashes.get(rel) if isinstance(indexed_hashes, dict) else None
        if not isinstance(digest, str):
            s.fail(f"{rel} is not listed in the Run 48 replay index")
            continue
        try:
            raw_log = _read_indexed_log(evidence, rel, digest)
        except (OSError, ValueError) as exc:
            s.fail(f"could not load historical {rel}: {exc}")
            continue
        rep = analyze_blast(
            pol, policy_source_bytes=pol_path.read_bytes(), ifs=ifs,
            log_text=raw_log.decode("utf-8", errors="replace"), log_path=f"evidence/{rel}",
            expected_probe_specs=specs,
        )
        c = rep.completeness
        s.add(f"{label}: {c.result}  {c.probes_completed}/{c.probes_total} probes, {c.kernel_events_correlated} kernel-correlated, "
              f"{c.dropped_events} dropped")
        if c.result != "COMPLETE":
            s.fail(f"{name} evidence is {c.result}")
    s.add("Established: replayed probe results are PID-correlated with kernel libsecpolev events (QEMU x86_64 TCG).")
    s.add("Not established: physical-hardware behaviour. COMPLETE != secure (the M3 capture is complete while unsafe).")
    return s


def step_boundary(root: Path) -> Step:
    s = Step("6. Evidence boundary: what has and has not been run on QNX")
    fixture_root = _run48_fixture_root(root, require_manifest=False)
    src = fixture_root / "qnx_demo/mutants/M3_2hop_escalate.secpol"
    engine = remediate_policy_text(src.read_text(encoding="utf-8"), str(src)).fixed_text
    hand = (fixture_root / "qnx_demo/mutants/M3_fixed.secpol").read_text(encoding="utf-8")
    cmp_ = compare_policies(hand, engine, "booted M3_fixed", "engine output")
    s.add(f"booted M3_fixed vs engine output: {cmp_['relation'].upper()}")
    for line in cmp_["only_in_b"][:2]:
        s.add(f"  engine keeps (booted fix removed): {line}")
    for line in cmp_["only_in_a"][:2]:
        s.add(f"  booted fix adds: {line}")
    status = "NOT YET BOOTED"
    built = fixture_root / "qnx_demo/build/M3_engine_fixed.secpol"
    evidence = fixture_root / "evidence"
    try:
        if not built.is_file():
            raise FileNotFoundError("historical engine-fixed policy copy is missing")
        current_engine_bytes = engine.encode("utf-8")
        historical_booted_bytes = built.read_bytes()
        if historical_booted_bytes != current_engine_bytes:
            current_digest = hashlib.sha256(current_engine_bytes).hexdigest()
            historical_digest = hashlib.sha256(historical_booted_bytes).hexdigest()
            status = "NOT YET BOOTED"
            s.add("  Run 48 is a historical replay fixture; its booted engine policy predates the current analyzer output.")
            s.add(f"  current engine sha256={current_digest[:16]}…; historical booted sha256={historical_digest[:16]}…")
        else:
            index = _load_json_object(_safe_evidence_file(evidence, "run_48/ARTIFACT_INDEX.json"), "Run 48 replay artifact index")
            hashes = index.get("evidence_logs_sha256")
            digest = hashes.get("M3_engine_fixed.log") if isinstance(hashes, dict) else None
            if not isinstance(digest, str) or re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None:
                raise ValueError("M3_engine_fixed.log is not SHA-256 indexed in the Run 48 replay fixture")
            raw_log = _read_indexed_log(evidence, "M3_engine_fixed.log", digest)
            try:
                from harness.verify_engine_fix import validate_engine_fix
            except ModuleNotFoundError as exc:
                if exc.name not in {"harness", "harness.verify_engine_fix"}:
                    raise
                from secpol_audit.verify_engine_fix import validate_engine_fix
            with tempfile.TemporaryDirectory(prefix="secpol-audit-boundary-") as temp_dir:
                log = Path(temp_dir) / "M3_engine_fixed.log"
                log.write_bytes(raw_log)
                fails = validate_engine_fix(src, built, log)
            status = "PASS" if not fails else "FAIL: " + "; ".join(fails)
    except Exception as exc:  # noqa: BLE001 - missing evidence and verifier crashes fail closed
        status = f"FAIL: engine-fix evidence unavailable or invalid: {type(exc).__name__}: {exc}"
    s.add(f"engine output booted on QNX: {status}")
    if status == "NOT YET BOOTED":
        s.add("  Historical Run 48 replay remains valid; boot the current output with make qemu-m3-engine-fixed to upgrade this status.")
    elif status != "PASS":
        s.fail(f"engine-fixed QNX evidence is not valid: {status}")
    s.data = {"relation": cmp_["relation"], "engine_fix_status": status}
    return s


def run_demo(root: Path, quick: bool = False) -> list[Step]:
    return [step_static(root), step_path(root), step_fix(root), step_oracle(quick), step_evidence(root), step_boundary(root)]


def format_demo(steps: list[Step]) -> str:
    out = ["secpol-audit demo  (host-only; replays committed QNX 8.0 QEMU captures; no SDK required)", ""]
    for st in steps:
        out.append(f"[{'ok' if st.ok else '!!'}] {st.title}")
        out += [f"     {ln}" for ln in st.lines]
        out.append("")
    ok = all(s.ok for s in steps)
    out.append("DEMO: " + ("COMPLETE" if ok else "A STEP FAILED"))
    return "\n".join(out) + "\n"


def register(sub: Any) -> None:
    p = sub.add_parser("demo", help="One-command tour from a source checkout (or --root PATH): findings, chain, remediation, oracle check, and historical Run 48 replay fixture")
    p.add_argument("--root", help="Use demo files from this repository root (default: bundled package demo)")
    p.add_argument("--quick", action="store_true", help="Skip the oracle benchmark step")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.set_defaults(func=_cmd_demo)


def _write_demo_result(steps: list[Step], output_format: str) -> int:
    if output_format == "json":
        sys.stdout.write(json.dumps([{"title": s.title, "ok": s.ok, "lines": s.lines, "data": s.data} for s in steps], indent=2) + "\n")
    else:
        sys.stdout.write(format_demo(steps))
    return 0 if all(s.ok for s in steps) else 1


def _copy_bundled_demo(destination: Path) -> None:
    package_root = resources.files("secpol_audit")
    for relative in _BUNDLE_FILES:
        resource = package_root
        for part in ("assets", "demo_bundle", *relative.split("/")):
            resource = resource.joinpath(part)
        target = destination.joinpath(*relative.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        with resources.as_file(resource) as source:
            shutil.copyfile(source, target)


def _cmd_demo(args: Any) -> int:
    root = find_root(args.root)
    if root is not None:
        return _write_demo_result(run_demo(root, quick=args.quick), args.format)
    if args.root:
        sys.stderr.write(f"ERROR: --root does not contain the required demo files: {args.root}\n")
        return 2
    try:
        with tempfile.TemporaryDirectory(prefix="secpol-audit-demo-") as temp_dir:
            bundled_root = Path(temp_dir)
            _copy_bundled_demo(bundled_root)
            steps = run_demo(bundled_root, quick=args.quick)
            return _write_demo_result(steps, args.format)
    except Exception as exc:  # noqa: BLE001 - package-data failures are not a successful demo
        sys.stderr.write(f"ERROR: bundled demo assets unavailable or invalid: {type(exc).__name__}: {exc}\n")
        return 1
