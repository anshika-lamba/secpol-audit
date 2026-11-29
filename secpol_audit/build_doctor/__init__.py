"""Structured QNX `.build` / `.ifs` Build Doctor with stable rule IDs, SARIF, and safe quick-fixes."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from secpol_audit.parser_secpol import parse_secpol_file

_VAR_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")
_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_ATTR_BLOCK_RE = re.compile(r"^\s*\[([^\]]+)\]\s*(.*)$")
_MAPPING_RE = re.compile(r"^\s*([^\s=#]+)\s*=\s*([^\s#]+)\s*$")
_OCTAL_RE = re.compile(r"^[0-7]{3,4}$")

KNOWN_BUILD_ATTRS = frozenset(
    {
        "autolink", "autoso", "big_pages", "bigendian", "cd", "chain", "cksum",
        "compress", "dperms", "drop", "dupignore", "filter", "followlink", "gid",
        "ifs_csa", "image", "include", "keeplinked", "keepsection", "linker",
        "module", "mount", "mtime", "optional", "page_align", "pagesizes", "perms",
        "phys_align", "physical", "prefix", "ram", "raw", "search", "script",
        "type", "uid", "virtual", "data", "code", "paddr_bias",
    }
)


@dataclass(frozen=True)
class BuildDiagnostic:
    rule_id: str
    severity: str  # "ERROR" | "WARNING" | "INFO"
    category: str  # "STATIC_ANALYSIS" | "HEURISTIC"; never implies mkifs was executed
    file: str
    line: int
    message: str
    remediation: str
    quick_fix_diff: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "remediation": self.remediation,
        }
        if self.quick_fix_diff is not None:
            d["quick_fix_diff"] = self.quick_fix_diff
        return d


@dataclass
class BuildDoctorReport:
    build_file: str
    secpol_file: str | None
    diagnostics: list[BuildDiagnostic] = field(default_factory=list)
    sections_found: list[str] = field(default_factory=list)
    target_paths: dict[str, int] = field(default_factory=dict)
    variables: dict[str, str] = field(default_factory=dict)

    @property
    def error_count(self) -> int:
        return sum(1 for d in self.diagnostics if d.severity == "ERROR")

    @property
    def warning_count(self) -> int:
        return sum(1 for d in self.diagnostics if d.severity == "WARNING")

    def to_dict(self) -> dict[str, Any]:
        return {
            "build_file": self.build_file,
            "secpol_file": self.secpol_file,
            "summary": {
                "errors": self.error_count,
                "warnings": self.warning_count,
                "info": sum(1 for d in self.diagnostics if d.severity == "INFO"),
                "total": len(self.diagnostics),
                "status": "FAIL" if self.error_count > 0 else "PASS",
            },
            "sections_found": self.sections_found,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }

    def to_sarif(self) -> dict[str, Any]:
        rules_seen: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        lvl_map = {"ERROR": "error", "WARNING": "warning", "INFO": "note"}
        for diag in self.diagnostics:
            if diag.rule_id not in rules_seen:
                rules_seen[diag.rule_id] = {
                    "id": diag.rule_id,
                    "shortDescription": {"text": diag.remediation},
                    "properties": {"category": diag.category},
                }
            results.append(
                {
                    "ruleId": diag.rule_id,
                    "level": lvl_map.get(diag.severity, "warning"),
                    "message": {"text": diag.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": diag.file},
                                "region": {"startLine": max(1, diag.line)},
                            }
                        }
                    ],
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "secpol-audit Build Doctor",
                            "version": "1.0.0",
                            "rules": list(rules_seen.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def analyze_build_file(
    build_path: str | Path,
    *,
    secpol_path: str | Path | None = None,
    host_root: str | Path | None = None,
    env: dict[str, str] | None = None,
) -> BuildDoctorReport:
    """Analyze a QNX `.build` / `.ifs` recipe with stable rule IDs `BD-001`..`BD-014`."""
    bp = Path(build_path)
    base_dir = Path(host_root) if host_root is not None else bp.parent
    env_vars = dict(os.environ if env is None else env)

    report = BuildDoctorReport(
        build_file=str(bp),
        secpol_file=str(secpol_path) if secpol_path else None,
    )
    diags = report.diagnostics
    try:
        raw_build = bp.read_bytes()
        text = raw_build.decode("utf-8")
    except UnicodeDecodeError as exc:
        line_no = raw_build[:exc.start].count(b"\\n") + 1
        diags.append(
            BuildDiagnostic(
                rule_id="BD-015",
                severity="ERROR",
                category="STATIC_ANALYSIS",
                file=str(bp),
                line=line_no,
                message=f"Buildfile is not valid UTF-8 (byte offset {exc.start})",
                remediation="Save the buildfile as UTF-8 before running static analysis.",
            )
        )
        return report
    except OSError as exc:
        diags.append(
            BuildDiagnostic(
                rule_id="BD-015",
                severity="ERROR",
                category="STATIC_ANALYSIS",
                file=str(bp),
                line=1,
                message=f"Unable to read buildfile: {exc}",
                remediation="Check that the buildfile exists and is readable.",
            )
        )
        return report

    declared_types: set[str] | None = None
    if secpol_path is not None and Path(secpol_path).is_file():
        pol = parse_secpol_file(secpol_path)
        declared_types = set(pol.types.keys())

    lines = text.splitlines()
    brace_depth = 0
    in_script = False
    has_startup_script = False
    has_boot_section = False
    section_start_line: int | None = None
    section_name: str | None = None
    section_body_lines = 0
    script_launched_types: list[tuple[int, str, str]] = []

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # Track brace balance
        open_b = stripped.count("{")
        close_b = stripped.count("}")
        if close_b > brace_depth + open_b:
            diags.append(
                BuildDiagnostic(
                    rule_id="BD-001",
                    severity="ERROR",
                    category="STATIC_ANALYSIS",
                    file=str(bp),
                    line=line_no,
                    message="Unmatched closing brace '}' in .build recipe",
                    remediation="Balance every '{' and '}' block in the .build file.",
                )
            )

        # Attribute / section header parsing
        am = _ATTR_BLOCK_RE.match(stripped)
        if am:
            attr_expr = am.group(1)
            rest = am.group(2).strip()
            # mkifs attribute tokens are whitespace-separated. Commas belong
            # inside values such as virtual=x86_64,bios and pagesizes=4k,16k.
            for part in re.split(r"\s+", attr_expr.strip()):
                if not part:
                    continue
                key = part.split("=", 1)[0].lstrip("+-?")
                val = part.split("=", 1)[1] if "=" in part else None
                if part not in KNOWN_BUILD_ATTRS and key not in KNOWN_BUILD_ATTRS:
                    diags.append(
                        BuildDiagnostic(
                            rule_id="BD-006",
                            severity="WARNING",
                            category="HEURISTIC",
                            file=str(bp),
                            line=line_no,
                            message=f"Unknown or unsupported mkifs attribute '{part}'",
                            remediation="Verify attribute against QNX 8.0 mkifs documentation.",
                        )
                    )
                if key in ("perms", "dperms") and val is not None:
                    if not _OCTAL_RE.match(val):
                        diags.append(
                            BuildDiagnostic(
                                rule_id="BD-005",
                                severity="ERROR",
                                category="STATIC_ANALYSIS",
                                file=str(bp),
                                line=line_no,
                                message=f"Invalid octal permission '{val}' in [{attr_expr}]",
                                remediation="Use a 3- or 4-digit octal mode such as 0755 or 0644.",
                                quick_fix_diff=f"- {raw_line}\n+ {raw_line.replace(val, '0755')}",
                            )
                        )
                    elif val.endswith("7") and len(val) >= 3 and val[-3:] == "777":
                        diags.append(
                            BuildDiagnostic(
                                rule_id="BD-011",
                                severity="WARNING",
                                category="HEURISTIC",
                                file=str(bp),
                                line=line_no,
                                message=f"World-writable permission '{val}' on IFS artifact",
                                remediation="Tighten permissions (e.g. 0755 for executables, 0644 for data).",
                                quick_fix_diff=f"- {raw_line}\n+ {raw_line.replace(val, '0755')}",
                            )
                        )
                if key in ("uid", "gid") and val is not None:
                    if not val.isdigit() or int(val) < 0 or int(val) > 65535:
                        diags.append(
                            BuildDiagnostic(
                                rule_id="BD-007",
                                severity="ERROR",
                                category="STATIC_ANALYSIS",
                                file=str(bp),
                                line=line_no,
                                message=f"Invalid {key}='{val}' (expected integer 0..65535)",
                                remediation=f"Specify a valid numeric {key} between 0 and 65535.",
                            )
                        )
                    elif key == "uid" and int(val) == 0:
                        diags.append(
                            BuildDiagnostic(
                                rule_id="BD-012",
                                severity="INFO",
                                category="HEURISTIC",
                                file=str(bp),
                                line=line_no,
                                message="Artifact explicitly owned by uid=0 (root)",
                                remediation="Prefer a dedicated non-root UID/GID where possible.",
                            )
                        )

            if "+script" in attr_expr or "script" in attr_expr:
                has_startup_script = True
                if "{" in rest:
                    in_script = True
                    section_start_line = line_no
                    section_name = "startup-script"
                    section_body_lines = 0
                    report.sections_found.append("startup-script")
            elif "virtual=" in attr_expr and "boot" in rest:
                has_boot_section = True
                if "{" in rest:
                    section_start_line = line_no
                    section_name = "boot"
                    section_body_lines = 0
                    report.sections_found.append("boot")

        # Undefined variable references (outside comments)
        for vm in _VAR_REF_RE.finditer(stripped):
            vname = vm.group(1) or vm.group(2)
            if vname and vname not in report.variables and vname not in env_vars:
                diags.append(
                    BuildDiagnostic(
                        rule_id="BD-004",
                        severity="WARNING",
                        category="HEURISTIC",
                        file=str(bp),
                        line=line_no,
                        message=f"Undefined variable reference '${{{vname}}}'",
                        remediation=f"Define '{vname}' in the build environment or recipe before use.",
                    )
                )

        # Inside script block
        if in_script and not am:
            if "}" in stripped and brace_depth <= 1:
                if section_body_lines == 0 and section_start_line is not None:
                    diags.append(
                        BuildDiagnostic(
                            rule_id="BD-009",
                            severity="WARNING",
                            category="HEURISTIC",
                            file=str(bp),
                            line=section_start_line,
                            message=f"Empty section '{section_name}' in .build recipe",
                            remediation="Populate the startup script or remove the empty block.",
                        )
                    )
                in_script = False
                section_start_line = None
            else:
                section_body_lines += 1
                # Track `on -T <type> ...` for policy cross-check
                tm = re.search(r"\bon\b.*?-T\s+([A-Za-z0-9_]+)", stripped)
                if tm:
                    script_launched_types.append((line_no, tm.group(1), stripped))
        elif section_start_line is not None and not am:
            if "}" in stripped and brace_depth <= 1:
                if section_body_lines == 0:
                    diags.append(
                        BuildDiagnostic(
                            rule_id="BD-009",
                            severity="WARNING",
                            category="HEURISTIC",
                            file=str(bp),
                            line=section_start_line,
                            message=f"Empty section '{section_name}' in .build recipe",
                            remediation="Populate the section or remove it.",
                        )
                    )
                section_start_line = None
            else:
                section_body_lines += 1
        elif brace_depth == 0 and not am:
            # File mapping line: target=host or variable assignment
            mm = _MAPPING_RE.match(stripped)
            if mm and not stripped.startswith("["):
                lhs, rhs = mm.group(1), mm.group(2)
                if lhs.startswith("/") or "/" in lhs:
                    if lhs in report.target_paths:
                        diags.append(
                            BuildDiagnostic(
                                rule_id="BD-003",
                                severity="ERROR",
                                category="STATIC_ANALYSIS",
                                file=str(bp),
                                line=line_no,
                                message=f"Duplicate target path '{lhs}' (first declared at line {report.target_paths[lhs]})",
                                remediation="Remove or rename the duplicate target path entry.",
                            )
                        )
                    else:
                        report.target_paths[lhs] = line_no

                    # Skip template placeholders like @SECPOL_BIN@
                    if not (rhs.startswith("@") and rhs.endswith("@")):
                        if rhs.startswith("/"):
                            diags.append(
                                BuildDiagnostic(
                                    rule_id="BD-010",
                                    severity="WARNING",
                                    category="HEURISTIC",
                                    file=str(bp),
                                    line=line_no,
                                    message=f"Absolute host path '{rhs}' reduces build portability",
                                    remediation="Use a relative path or QNX_TARGET-based search path.",
                                )
                            )
                        # Check missing local relative host file when it looks like a local build path
                        if ("/" in rhs or rhs.endswith((".bin", ".secpol", ".so", ".conf"))) and not rhs.startswith(("/", "$")):
                            candidate = base_dir / rhs
                            if not candidate.exists():
                                diags.append(
                                    BuildDiagnostic(
                                        rule_id="BD-002",
                                        severity="WARNING",
                                        category="HEURISTIC",
                                        file=str(bp),
                                        line=line_no,
                                        message=f"Host file '{rhs}' not found relative to '{base_dir}'",
                                        remediation="Build the artifact first or fix the host source path.",
                                    )
                                )
                else:
                    amv = _VAR_ASSIGN_RE.match(stripped)
                    if amv:
                        report.variables[amv.group(1)] = amv.group(2)

        brace_depth = max(0, brace_depth + open_b - close_b)

    if brace_depth != 0:
        diags.append(
            BuildDiagnostic(
                rule_id="BD-001",
                severity="ERROR",
                category="STATIC_ANALYSIS",
                file=str(bp),
                line=len(lines),
                message=f"Unclosed '{{' block at end of file (depth={brace_depth})",
                remediation="Close all open '{' blocks before EOF.",
            )
        )

    if not has_startup_script:
        diags.append(
            BuildDiagnostic(
                rule_id="BD-008",
                severity="WARNING",
                category="HEURISTIC",
                file=str(bp),
                line=1,
                message="Missing [+script] startup-script section",
                remediation="Add a [+script] startup-script block to initialize services at boot.",
            )
        )

    if not has_boot_section:
        diags.append(
            BuildDiagnostic(
                rule_id="BD-013",
                severity="INFO",
                category="HEURISTIC",
                file=str(bp),
                line=1,
                message="No [virtual=...] boot section detected (fragment or partial recipe)",
                remediation="Ensure this file is included by a top-level boot recipe or add a [virtual=...] boot block.",
            )
        )

    if declared_types is not None:
        for lno, tname, _line in script_launched_types:
            if tname not in declared_types:
                diags.append(
                    BuildDiagnostic(
                        rule_id="BD-014",
                        severity="ERROR",
                        category="STATIC_ANALYSIS",
                        file=str(bp),
                        line=lno,
                        message=f"Startup script launches 'on -T {tname}', which is not declared in '{secpol_path}'",
                        remediation=f"Declare 'type {tname};' in the .secpol file or fix the -T argument.",
                    )
                )

    return report


__all__ = ["BuildDiagnostic", "BuildDoctorReport", "analyze_build_file"]
