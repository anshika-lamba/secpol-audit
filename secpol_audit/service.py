"""Shared Service Layer — single source of truth for CLI, MCP, Dashboard, TUI, and VS Code (Part B & O)."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import Any

from secpol_audit.blast import (
    analyze_blast,
    load_expected_probes_manifest,
)
from secpol_audit.build_doctor import analyze_build_file
from secpol_audit.checks import run_all_checks
from secpol_audit.ipc import IpcEdge, analyze_ipc_topology, build_demo_scenarios, extract_ipc_from_qnx_log
from secpol_audit.parser_ifs import parse_ifs_file
from secpol_audit.parser_secpol import parse_secpol_file
from secpol_audit.paths import analyze_paths
from secpol_audit.provenance import BuildWitnessChain, build_e2e_policy_witness
from secpol_audit.remediate import remediate_policy_text
from secpol_audit.sarif import findings_to_sarif
from secpol_audit.target import DEFAULT_PROFILES, inspect_mock_target, inspect_qnx_qemu_log

_SECRET_PATTERNS = (
    re.compile(r"(ghp_[A-Za-z0-9]{20,})"),
    re.compile(r"(AIza[0-9A-Za-z\-_]{20,})"),
    re.compile(r"(?i)(password|secret|token|api[_-]?key)\s*[:=]\s*['\"]?([^\s'\"]{6,})"),
)


def redact_secrets(text: str) -> str:
    """Redact common credential/token patterns before emitting tool responses."""
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


class WorkspaceSecurityError(PermissionError):
    """Raised on path traversal, symlink escape, or unauthorized write attempt."""


class SecpolPlatformService:
    """Workspace-confined shared service backing every surface of secpol-audit."""

    def __init__(self, workspace_root: str | Path) -> None:
        self.workspace_root = Path(workspace_root).resolve()

    def resolve_safe_path(self, rel_or_abs: str | Path, *, must_exist: bool = True) -> Path:
        """Resolve a path strictly inside `workspace_root`, rejecting `..` and symlink escapes."""
        raw = Path(rel_or_abs)
        candidate = (self.workspace_root / raw) if not raw.is_absolute() else raw
        resolved = candidate.resolve()
        try:
            resolved.relative_to(self.workspace_root)
        except ValueError as exc:
            raise WorkspaceSecurityError(
                f"Path '{rel_or_abs}' escapes workspace root '{self.workspace_root}'"
            ) from exc
        if must_exist and not resolved.exists():
            raise FileNotFoundError(f"Workspace file not found: '{rel_or_abs}'")
        return resolved

    def list_policies(self) -> list[str]:
        return sorted(
            p.relative_to(self.workspace_root).as_posix()
            for p in self.workspace_root.rglob("*.secpol")
            if p.is_file()
        )

    def list_build_files(self) -> list[str]:
        files: list[str] = []
        for pat in ("*.ifs", "*.ifs.in", "*.build"):
            for p in self.workspace_root.rglob(pat):
                if p.is_file():
                    files.append(p.relative_to(self.workspace_root).as_posix())
        return sorted(set(files))

    def check_toolchain(self) -> dict[str, Any]:
        tools = {}
        for name in ("qcc", "q++", "secpolcompile", "mkifs", "qemu-system-x86_64", "gcc", "python3", "node"):
            found = shutil.which(name)
            tools[name] = {"available": found is not None, "path": found}
        return {
            "workspace_root": str(self.workspace_root),
            "tools": tools,
            "qnx_sdp_available": bool(tools["qcc"]["available"] and tools["secpolcompile"]["available"]),
            "qemu_available": bool(tools["qemu-system-x86_64"]["available"]),
        }

    def analyze_policy(
        self,
        policy_path: str,
        *,
        ifs_path: str | None = None,
        include_sarif: bool = False,
    ) -> dict[str, Any]:
        pp = self.resolve_safe_path(policy_path)
        ip = self.resolve_safe_path(ifs_path) if ifs_path else None
        policy = parse_secpol_file(pp)
        ifs = parse_ifs_file(ip, workspace_root=self.workspace_root) if ip else None
        check_res = run_all_checks(policy, ifs=ifs)
        findings = check_res[0] if isinstance(check_res, tuple) else check_res
        path_res = analyze_paths(policy, ifs=ifs)
        out: dict[str, Any] = {
            "policy": pp.relative_to(self.workspace_root).as_posix(),
            "ifs": ip.relative_to(self.workspace_root).as_posix() if ip else None,
            "types_count": len(policy.types),
            "findings_count": len(findings),
            "escalation_chains": [c.to_dict() if hasattr(c, "to_dict") else c for c in path_res.escalation_paths],
            "findings": [f.to_dict() for f in findings],
        }
        if include_sarif:
            out["sarif"] = findings_to_sarif(findings)
        return out

    def analyze_blast_radius(
        self,
        policy_path: str,
        *,
        ifs_path: str | None = None,
        log_path: str | None = None,
        expected_probes_path: str | None = None,
        origin: str | None = None,
    ) -> dict[str, Any]:
        pp = self.resolve_safe_path(policy_path)
        ip = self.resolve_safe_path(ifs_path) if ifs_path else None
        lp = self.resolve_safe_path(log_path) if log_path else None
        ep = self.resolve_safe_path(expected_probes_path) if expected_probes_path else None
        policy = parse_secpol_file(pp)
        ifs = parse_ifs_file(ip, workspace_root=self.workspace_root) if ip else None
        expected = load_expected_probes_manifest(ep) if ep else None
        log_text = lp.read_text(encoding="utf-8", errors="replace") if lp else None
        report = analyze_blast(
            policy,
            ifs=ifs,
            log_text=log_text,
            log_path=lp.relative_to(self.workspace_root).as_posix() if lp else None,
            expected_probe_specs=expected,
        )
        return report.to_dict()

    def explain_findings(
        self, policy_path: str, *, ifs_path: str | None = None, finding_ids: list[str] | None = None
    ) -> dict[str, Any]:
        """Deterministic, validated explanations. Never calls a model or the network from the service."""
        from secpol_audit import explain as _explain
        from secpol_audit.remediate import remediate_policy_text

        pp = self.resolve_safe_path(policy_path)
        ip = self.resolve_safe_path(ifs_path) if ifs_path else None
        policy = parse_secpol_file(pp)
        ifs = parse_ifs_file(ip, workspace_root=self.workspace_root) if ip else None
        findings, path_res = run_all_checks(policy, ifs=ifs, include_paths=True)
        remediation = remediate_policy_text(pp.read_text(encoding="utf-8"), str(pp), ifs=ifs)
        facts = _explain.build_facts(
            findings, path_res, remediation.cut_edges, sorted(policy.types),
            remediation_verified=remediation.after_chains == 0,
            remediation_after_chains=remediation.after_chains,
        )
        ids = list(finding_ids or list(facts["findings"])[:8])
        unknown = [i for i in ids if i not in facts["findings"]]
        if unknown:
            raise ValueError(f"unknown finding ID(s): {', '.join(unknown)}")
        results = _explain.explain_findings(facts, ids, _explain.TemplateProvider())
        return {"provider": "template", "facts": facts, "explanations": results}

    def compare_policies(self, policy_a: str, policy_b: str) -> dict[str, Any]:
        from secpol_audit.equiv import compare_policies as _compare

        a, b = self.resolve_safe_path(policy_a), self.resolve_safe_path(policy_b)
        return _compare(
            a.read_text(encoding="utf-8"), b.read_text(encoding="utf-8"),
            a.relative_to(self.workspace_root).as_posix(), b.relative_to(self.workspace_root).as_posix(),
        )

    def analyze_trace(
        self, trace_path: str, *, policy_path: str | None = None, ifs_path: str | None = None, storm_threshold: int = 5
    ) -> dict[str, Any]:
        from secpol_audit import trace as _trace

        tp = self.resolve_safe_path(trace_path)
        permitted = type_map = None
        if policy_path:
            permitted = _trace.policy_connect_pairs(parse_secpol_file(self.resolve_safe_path(policy_path)))
        if ifs_path:
            type_map = _trace.type_map_from_ifs(parse_ifs_file(self.resolve_safe_path(ifs_path), workspace_root=self.workspace_root))
        with tp.open(encoding="utf-8", errors="replace") as fh:
            model = _trace.parse_traceprinter(fh, tp.relative_to(self.workspace_root).as_posix())
        return _trace.analyze_trace(model, type_map=type_map, permitted=permitted, storm_threshold=storm_threshold)

    def preview_remediation(self, policy_path: str) -> dict[str, Any]:
        pp = self.resolve_safe_path(policy_path)
        res = remediate_policy_text(pp.read_text(encoding='utf-8'))
        return res.to_dict()

    def run_build_doctor(
        self,
        build_path: str,
        *,
        secpol_path: str | None = None,
        include_sarif: bool = False,
    ) -> dict[str, Any]:
        bp = self.resolve_safe_path(build_path)
        sp = self.resolve_safe_path(secpol_path) if secpol_path else None
        rep = analyze_build_file(bp, secpol_path=sp, host_root=bp.parent)
        out = rep.to_dict()
        if include_sarif:
            out["sarif"] = rep.to_sarif()
        return out

    def inspect_evidence_manifest(self) -> dict[str, Any]:
        mp = self.resolve_safe_path("evidence/MANIFEST.json")
        return json.loads(mp.read_text(encoding="utf-8"))

    def inspect_canonical_evidence_index(self) -> dict[str, Any]:
        """Resolve and integrity-check the canonical evidence index behind the root pointer."""
        root_manifest = self.inspect_evidence_manifest()
        if root_manifest.get("schema_version") != 3:
            return root_manifest

        canonical = root_manifest.get("canonical_capture")
        if not isinstance(canonical, dict):
            raise ValueError("Canonical evidence pointer is missing canonical_capture")
        relative_index = canonical.get("index_path")
        expected_sha = canonical.get("index_sha256")
        if not isinstance(relative_index, str) or not relative_index:
            raise ValueError("Canonical evidence pointer has no index_path")
        if not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            raise ValueError("Canonical evidence pointer has an invalid index SHA-256")

        index_path = self.resolve_safe_path(Path("evidence") / relative_index)
        index_bytes = index_path.read_bytes()
        actual_sha = hashlib.sha256(index_bytes).hexdigest()
        if actual_sha != expected_sha:
            raise ValueError(
                f"Canonical evidence index SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
            )
        index = json.loads(index_bytes.decode("utf-8"))
        if not isinstance(index, dict):
            raise ValueError("Canonical evidence index root must be a JSON object")
        if index.get("source_commit") != canonical.get("source_commit"):
            raise ValueError("Canonical evidence index source_commit does not match root pointer")
        if index.get("capture_date") != canonical.get("capture_date"):
            raise ValueError("Canonical evidence index capture_date does not match root pointer")
        return index

    def inspect_target(self, profile_name: str = "qemu-m3-capture") -> dict[str, Any]:
        capture_map = {
            "qemu-m3-capture": "evidence/blast/M3_blast_escalate.log",
            "qemu-m0-capture": "evidence/blast/M0_blast_clean.log",
            "qemu-adas-capture": "evidence/adas_blast/ADAS_12svc_blast.log",
        }
        if profile_name in capture_map:
            lp = self.resolve_safe_path(capture_map[profile_name])
            return inspect_qnx_qemu_log(lp, profile_name=profile_name).to_dict()
        prof = DEFAULT_PROFILES.get(profile_name)
        if prof is None:
            raise ValueError(f"Unknown target profile '{profile_name}'")
        if prof.transport == "mock":
            return inspect_mock_target(prof).to_dict()
        return {
            "target_name": prof.name,
            "transport": prof.transport,
            "evidence_level": "UNCONNECTED",
            "note": f"Target '{prof.name}' requires live QEMU/SSH/serial transport; use 'qemu-m3-capture' or 'qemu-adas-capture' for committed QNX 8.0 captures.",
        }

    def analyze_ipc_scenario(self, scenario: str = "qnx-adas-live") -> dict[str, Any]:
        live_map = {
            "qnx-adas-live": "evidence/adas_blast/ADAS_12svc_blast.log",
            "qnx-m3-live": "evidence/blast/M3_blast_escalate.log",
        }
        if scenario in live_map:
            lp = self.resolve_safe_path(live_map[scenario])
            return extract_ipc_from_qnx_log(lp).to_dict()
        scenarios = build_demo_scenarios()
        if scenario not in scenarios:
            raise ValueError(f"Unknown IPC scenario '{scenario}' (available: {sorted(list(live_map) + list(scenarios))})")
        return analyze_ipc_topology(scenarios[scenario]).to_dict()

    def build_e2e_witness(self, target: str = "ADAS_12svc_blast") -> dict[str, Any]:
        targets = {
            "M0_blast_clean": (
                "qnx_demo/mutants/M0_blast_clean.secpol",
                "qnx_demo/build_blast.ifs.in",
                "qnx_demo/blast_expected_probes.json",
                "evidence/blast/M0_blast_clean.log",
            ),
            "M3_blast_escalate": (
                "qnx_demo/mutants/M3_blast_escalate.secpol",
                "qnx_demo/build_blast.ifs.in",
                "qnx_demo/blast_expected_probes.json",
                "evidence/blast/M3_blast_escalate.log",
            ),
            "ADAS_12svc_blast": (
                "qnx_demo/mutants/ADAS_12svc_blast.secpol",
                "qnx_demo/build_adas_blast.ifs.in",
                "qnx_demo/adas_expected_probes.json",
                "evidence/adas_blast/ADAS_12svc_blast.log",
            ),
            "ADAS_12svc_fixed_blast": (
                "qnx_demo/mutants/ADAS_12svc_fixed_blast.secpol",
                "qnx_demo/build_adas_blast.ifs.in",
                "qnx_demo/adas_expected_probes.json",
                "evidence/adas_blast/ADAS_12svc_fixed_blast.log",
            ),
        }
        if target not in targets:
            raise ValueError(f"Unknown E2E witness target '{target}' (available: {sorted(targets)})")
        sp, ip, mp, lp = targets[target]
        chain = build_e2e_policy_witness(
            self.workspace_root,
            chain_id=f"e2e-{target}",
            secpol_rel=sp,
            ifs_rel=ip,
            manifest_rel=mp,
            log_rel=lp,
        )
        return chain.to_dict()

    def build_witness_from_manifest(self) -> dict[str, Any]:
        root_manifest = self.inspect_evidence_manifest()
        data = self.inspect_canonical_evidence_index()
        source_commit = str(data.get("source_commit", "unknown"))
        chain = BuildWitnessChain(chain_id=f"secpol-audit-{source_commit[:8]}")
        chain.append(
            "MANIFEST_LOADED",
            {
                "source_commit": source_commit,
                "capture_date": data.get("capture_date"),
                "qnx_sdp_version": data.get("qnx_sdp_version"),
                "canonical_capture": root_manifest.get("canonical_capture"),
            },
        )

        if root_manifest.get("schema_version") == 3:
            canonical = root_manifest["canonical_capture"]
            index_rel = Path("evidence") / str(canonical["index_path"])
            index_path = self.resolve_safe_path(index_rel)
            chain.record_artifact(index_rel.as_posix(), index_path)

            historical = root_manifest.get("historical_archive")
            if isinstance(historical, dict) and isinstance(historical.get("path"), str):
                archive_rel = Path("evidence") / historical["path"]
                archive_path = self.resolve_safe_path(archive_rel)
                chain.record_artifact(archive_rel.as_posix(), archive_path)

            for name in sorted(data.get("policies_sha256", {})):
                matches = [
                    Path(rel) for rel in self.list_policies()
                    if Path(rel).name == name
                ]
                if len(matches) == 1:
                    policy_rel = matches[0]
                    policy_path = self.resolve_safe_path(policy_rel)
                    chain.record_artifact(policy_rel.as_posix(), policy_path)

            # These files live in temporary Actions artifact bundles, not in the
            # repository checkout. Record their declared identity as a separate
            # hash-chained metadata event instead of pretending to hash local files.
            for artifact in sorted(data.get("artifacts", []), key=lambda item: item.get("id", 0)):
                if not isinstance(artifact, dict):
                    continue
                chain.append(
                    "EXTERNAL_ACTIONS_ARTIFACT_INDEXED",
                    {
                        "artifact_id": artifact.get("id"),
                        "name": artifact.get("name"),
                        "archive_sha256": artifact.get("archive_sha256"),
                        "size_bytes": artifact.get("size_bytes"),
                        "expires_at": artifact.get("expires_at"),
                    },
                )
            chain.append(
                "ATTESTED_SUBJECTS_INDEXED",
                {
                    "provenance_manifest_sha256": root_manifest.get("provenance_manifest_sha256"),
                    "oracle_receipt_sha256": root_manifest.get("oracle_receipt_sha256"),
                },
            )
        else:
            for rel in sorted(data.get("evidence_logs_sha256", {}).keys()):
                p = self.resolve_safe_path(Path("evidence") / rel)
                chain.record_artifact(f"evidence/{rel}", p)
        return chain.to_dict()



__all__ = ["SecpolPlatformService", "WorkspaceSecurityError", "redact_secrets"]
