"""Parser boundary tests: documented mkifs constructs are modelled, refused or flagged, never ignored."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from secpol_audit import cli, mkifs_conformance as mc
from secpol_audit.checks import run_ifs_checks
from secpol_audit.ir import ParseDiagnostic
from secpol_audit.parser_ifs import parse_ifs_file, parse_ifs_text

ROOT = Path(__file__).resolve().parents[1]
ROWS = mc.evaluate()


@pytest.mark.parametrize("row", ROWS, ids=[r["id"] for r in ROWS])
def test_every_documented_construct_has_its_expected_outcome(row) -> None:
    assert row["ok"], f"{row['id']} {row['construct']}: expected {row['expect']}, got {row['outcome']} {row['executables']} {row['detail']}"


def test_no_construct_is_silently_ignored() -> None:
    assert mc.silent_ignore_count(ROWS) == 0


def test_documentation_baseline_is_never_labelled_as_live_qnx() -> None:
    rendered = mc.render_markdown(ROWS)
    assert "QNX_7_1_DOC_TABLE" in rendered
    assert "HOST_STATIC" in rendered
    assert "QNX_8_0_LIVE_ORACLE" in rendered
    assert "does not execute mkifs" in rendered


def test_checked_in_conformance_doc_matches_the_code() -> None:
    doc = (ROOT / "docs/MKIFS_CONFORMANCE.md").read_text(encoding="utf-8")
    assert doc == mc.render_markdown(ROWS), "regenerate with: python -m secpol_audit.mkifs_conformance --markdown > docs/MKIFS_CONFORMANCE.md"


def test_conformance_cli(capsys) -> None:
    assert cli.main(["ifs-conformance"]) == 0
    assert "0" in capsys.readouterr().out.splitlines()[-1]


# --- regressions for the silent false-PASS classes found while building the table ----------


def test_host_file_startup_script_is_analyzed_not_skipped(tmp_path: Path) -> None:
    """Before: '[+script] startup.sh' produced zero commands and disabled every wiring check."""
    (tmp_path / "main.build").write_text(mc.BOOT + "[+script] startup.sh\n")
    (tmp_path / "startup.sh").write_text("unsafe_svc &\nsecpolpush p.bin\n")
    ir = parse_ifs_file(tmp_path / "main.build")
    assert ir.has_startup_script
    assert [c.executable for c in ir.commands] == ["unsafe_svc", "secpolpush"]
    assert {f.rule_id for f in run_ifs_checks(ir)} >= {"PRE_SECPOLPUSH_LAUNCH"}
    assert Path(ir.commands[0].span.file).name == "startup.sh" and ir.commands[0].span.line == 1


def test_host_script_text_input_refuses_instead_of_skipping() -> None:
    with pytest.raises(ParseDiagnostic) as exc:
        parse_ifs_text(mc.BOOT + "[+script] startup.sh\n", "mem")
    assert exc.value.code == "UNSUPPORTED_CONSTRUCT"


def test_host_script_inside_an_included_file_resolves_relative_to_it(tmp_path: Path) -> None:
    (tmp_path / "main.build").write_text(mc.BOOT + "[+include] sub/child.build\n")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub/child.build").write_text("[+script] x.sh\n")
    (tmp_path / "sub/x.sh").write_text("deep_svc &\n")
    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        ir = parse_ifs_file(tmp_path / "main.build")
    finally:
        os.chdir(cwd)
    assert [c.executable for c in ir.commands] == ["deep_svc"]


def test_host_script_cannot_escape_the_workspace(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (tmp_path / "outside.sh").write_text("evil &\n")
    (ws / "main.build").write_text(mc.BOOT + f"[+script] {tmp_path / 'outside.sh'}\n")
    with pytest.raises(ParseDiagnostic) as exc:
        parse_ifs_file(ws / "main.build", workspace_root=ws)
    assert "escapes workspace root" in exc.value.message


def test_host_script_with_several_files_on_one_line_is_refused(tmp_path: Path) -> None:
    (tmp_path / "main.build").write_text(mc.BOOT + "[+script] a.sh b.sh\n")
    (tmp_path / "a.sh").write_text("a &\n")
    (tmp_path / "b.sh").write_text("b &\n")
    with pytest.raises(ParseDiagnostic):
        parse_ifs_file(tmp_path / "main.build")


def test_shell_operator_is_reported_with_its_location() -> None:
    ir = parse_ifs_text(mc.BOOT + "[+script] .script = {\n a_svc && b_svc &\n}\n", "m.build")
    f = [x for x in run_ifs_checks(ir) if x.rule_id == "IFS_SHELL_SYNTAX_IGNORED"]
    assert len(f) == 1 and f[0].span.line == 6 and f[0].metadata["operators"] == ["&&"]


def test_modifiers_alone_on_a_line_do_not_hide_following_commands() -> None:
    ir = parse_ifs_text(mc.BOOT + "[+script] .script = {\n [pri=20f]\n svc &\n}\n", "m.build")
    assert [c.executable for c in ir.commands] == ["svc"]


def test_escaped_backslash_at_line_end_is_not_a_continuation() -> None:
    ir = parse_ifs_text(mc.BOOT + "[+script] .script = {\n svc a\\\\ &\n}\n", "m.build")
    assert [c.executable for c in ir.commands] == ["svc"]
