"""Unit tests for the fail-closed QNX 8.0 `build.ifs` startup-script parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from secpol_audit.ir import ParseDiagnostic
from secpol_audit.checks import run_ifs_checks
from secpol_audit.parser_ifs import parse_ifs_file, parse_ifs_text


def test_parse_valid_ifs_with_arbitrary_on_flag_order() -> None:
    src = """
    [virtual=x86_64,bios +compress] boot = {
        startup-x86
        procnto-smp-instr -v
    }

    [+script] startup-script = {
        display_msg "Starting QNX 8.0..."
        PATH=/proc/boot:/bin:/usr/bin
        LD_LIBRARY_PATH=/proc/boot:/lib:/usr/lib
        procmgr_symlink /dev/console /dev/tty
        reopen /dev/ser1

        secpolpush -r /etc/ranges /etc/secpol.bin
        on -T slogger2_t -u 20:20 slogger2
        waitfor /dev/slog2 5
        on -u 21:21 -T io_sock_t io-sock
        on -T can_hal_t /proc/boot/can_hal &
        echo "boot done"
        pidin -f a_n
    }

    /proc/boot/slogger2=slogger2
    """
    ir = parse_ifs_text(src, "build.ifs")
    assert ir.has_startup_script is True
    assert len(ir.secpolpush_lines) == 1
    push_cmd = [c for c in ir.commands if c.is_secpolpush][0]
    assert push_cmd.secpolpush_args == ("-r", "/etc/ranges", "/etc/secpol.bin")

    daemons = [c for c in ir.commands if not c.is_builtin and not c.is_secpolpush]
    assert [(d.executable, d.on_type, d.on_user, d.background) for d in daemons] == [
        ("slogger2", "slogger2_t", "20:20", False),
        ("io-sock", "io_sock_t", "21:21", False),
        ("can_hal", "can_hal_t", None, True),
        ("echo", None, None, False),
        ("pidin", None, None, False),
    ]


def test_parse_builtins_vs_services() -> None:
    src = """
    [+script] startup-script = {
        display_msg "hi"
        waitfor /dev/null
        PATH=/proc/boot
        LD_LIBRARY_PATH=/lib
        procmgr_symlink /a /b
        reopen /dev/ser1
        sleep 1
        echo "ok"
        pidin -f a_n
        secpolpush /etc/secpol.bin
        ./can_server &
        ota_agent &
    }
    """
    ir = parse_ifs_text(src, "builtins.ifs")
    services = [c.executable for c in ir.commands if not c.is_builtin and not c.is_secpolpush]
    assert services == ["sleep", "echo", "pidin", "can_server", "ota_agent"]


def test_fail_closed_on_missing_T_argument() -> None:
    src_end = """
    [+script] startup-script = {
        secpolpush /etc/secpol.bin
        on -u 20:20 -T
    }
    """
    with pytest.raises(ParseDiagnostic) as exc1:
        parse_ifs_text(src_end, "bad_T_end.ifs")
    assert exc1.value.code == "PARSE_ERROR"

    src_flag = """
    [+script] startup-script = {
        secpolpush /etc/secpol.bin
        on -T -u 20:20 slogger2
    }
    """
    with pytest.raises(ParseDiagnostic) as exc2:
        parse_ifs_text(src_flag, "bad_T_flag.ifs")
    assert exc2.value.code == "PARSE_ERROR"


def test_fail_closed_on_unterminated_startup_script() -> None:
    src = """
    [+script] startup-script = {
        secpolpush /etc/secpol.bin
        on -T slogger2_t slogger2
    """
    with pytest.raises(ParseDiagnostic) as excinfo:
        parse_ifs_text(src, "unterm.ifs")
    assert excinfo.value.code == "PARSE_ERROR"
    assert "Unterminated" in excinfo.value.message


def test_fail_closed_on_malformed_script_header_and_unclosed_quote() -> None:
    bad_header = "[+script] startup-script = nope\n"
    with pytest.raises(ParseDiagnostic) as exc1:
        parse_ifs_text(bad_header, "bad_hdr.ifs")
    assert exc1.value.code == "PARSE_ERROR"

    bad_quote = '[+script] startup-script = {\n    display_msg "unclosed\n}\n'
    with pytest.raises(ParseDiagnostic) as exc2:
        parse_ifs_text(bad_quote, "bad_quote.ifs")
    assert exc2.value.code == "PARSE_ERROR"


def test_fail_closed_on_missing_executable_after_on() -> None:
    src = """
    [+script] startup-script = {
        secpolpush /etc/secpol.bin
        on -T slogger2_t
    }
    """
    with pytest.raises(ParseDiagnostic) as excinfo:
        parse_ifs_text(src, "no_exe.ifs")
    assert excinfo.value.code == "PARSE_ERROR"


def test_fail_closed_missing_ifs_file() -> None:
    with pytest.raises(ParseDiagnostic) as excinfo:
        parse_ifs_file("/nonexistent/build.ifs")
    assert excinfo.value.code == "PARSE_ERROR"


def test_on_attached_flags_and_env_prefix_and_unsupported_flag() -> None:
    ir = parse_ifs_text(
        """
        [+script] startup-script = {
            secpolpush /etc/secpol.bin
            LD_LIBRARY_PATH=/lib on -Tcan_hal_t -u23:23 /proc/boot/can_hal &
        }
        """,
        "attached.ifs",
    )
    daemons = [c for c in ir.commands if not c.is_builtin and not c.is_secpolpush]
    assert len(daemons) == 1
    assert daemons[0].on_type == "can_hal_t"
    assert daemons[0].on_user == "23:23"
    assert daemons[0].executable == "can_hal"

    with pytest.raises(ParseDiagnostic) as excinfo:
        parse_ifs_text(
            """
            [+script] startup-script = {
                secpolpush /etc/secpol.bin
                on -Z bogus_svc
            }
            """,
            "badflag.ifs",
        )
    assert excinfo.value.code == "UNSUPPORTED_CONSTRUCT"



def test_parse_ifs_file_expands_nested_mkifs_includes_in_place(tmp_path: Path) -> None:
    root = tmp_path / "root.build"
    child = tmp_path / "child.build"
    grandchild = tmp_path / "grandchild.build"
    root.write_text(
        "[+script] startup-script = {\n"
        "  secpolpush /etc/secpol.bin\n"
        "}\n"
        "[+include] child.build\n"
        "[+script] root-after = {\n"
        "  on -T root_t /proc/boot/rootd\n"
        "}\n",
        encoding="utf-8",
    )
    child.write_text(
        "[+include]\n"
        "grandchild.build\n"
        "[-include]\n"
        "[+script] child-script = {\n"
        "  on -T child_t /proc/boot/childd\n"
        "}\n",
        encoding="utf-8",
    )
    grandchild.write_text(
        "[-include]\n"
        "[+script] grandchild-script = {\n"
        "  on -T grandchild_t /proc/boot/grandchildd\n"
        "}\n",
        encoding="utf-8",
    )
    ir = parse_ifs_file(root)
    assert [c.executable for c in ir.commands] == ["secpolpush", "grandchildd", "childd", "rootd"]
    assert ir.commands[0].is_builtin is False
    assert ir.commands[0].is_secpolpush is True
    assert [Path(c.span.file).name for c in ir.commands] == [
        "root.build", "grandchild.build", "child.build", "root.build"
    ]


def test_parse_ifs_file_rejects_circular_mkifs_include(tmp_path: Path) -> None:
    a = tmp_path / "a.build"
    b = tmp_path / "b.build"
    a.write_text("[+include] b.build\n", encoding="utf-8")
    b.write_text("[+include] a.build\n", encoding="utf-8")
    with pytest.raises(ParseDiagnostic, match="Circular mkifs"):
        parse_ifs_file(a)


def test_parse_ifs_file_fails_closed_on_unresolved_variable_include(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("QNX_TARGET", raising=False)
    root = tmp_path / "root.build"
    root.write_text("[+include] " + "$" + "{QNX_TARGET}/etc/child.build\n", encoding="utf-8")
    with pytest.raises(ParseDiagnostic, match="cannot be resolved statically"):
        parse_ifs_file(root)


def test_parse_ifs_file_does_not_mistake_normal_attribute_file_for_include(tmp_path: Path) -> None:
    root = tmp_path / "root.build"
    root.write_text(
        "[uid=0] /proc/boot/app=/host/build/app\n"
        "[+script] startup-script = {\n"
        "  on -T app_t /proc/boot/app\n"
        "}\n",
        encoding="utf-8",
    )
    ir = parse_ifs_file(root)
    assert [command.executable for command in ir.commands] == ["app"]


def test_include_stream_order_not_per_file_line_numbers_controls_pre_secpolpush(tmp_path: Path) -> None:
    root = tmp_path / "root.build"
    child = tmp_path / "child.build"
    root.write_text(
        "[+include] child.build\n"
        "[+script] root-script = {\n"
        "  secpolpush /etc/secpol.bin\n"
        "}\n",
        encoding="utf-8",
    )
    child.write_text(
        "[+script] child-script = {\n"
        "  on -T child_t /proc/boot/childd\n"
        "}\n",
        encoding="utf-8",
    )
    ir = parse_ifs_file(root)
    findings = run_ifs_checks(ir)
    assert any(f.rule_id == "PRE_SECPOLPUSH_LAUNCH" for f in findings)


def test_background_sleep_is_audited_but_foreground_diagnostics_are_not_services() -> None:
    ir = parse_ifs_text(
        "[+script] startup-script = {\n"
        "  secpolpush /etc/secpol.bin\n"
        "  echo booting\n"
        "  pidin -f a_n\n"
        "  sleep 1\n"
        "  sleep 999 &\n"
        "}\n",
        "diagnostics.ifs",
    )
    findings = run_ifs_checks(ir)
    service_findings = [f for f in findings if f.rule_id == "UNTYPED_IFS_SERVICE"]
    assert len(service_findings) == 1
    assert service_findings[0].metadata["executable"] == "sleep"


def test_parse_ifs_file_rejects_workspace_include_escape(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    root = workspace / "root.build"
    outside = tmp_path / "outside.build"
    root.write_text("[+include] ../outside.build\n", encoding="utf-8")
    outside.write_text("[+script] external = {\n  display_msg outside\n}\n", encoding="utf-8")
    with pytest.raises(ParseDiagnostic, match="escapes workspace root"):
        parse_ifs_file(root, workspace_root=workspace)


def test_parse_ifs_file_rejects_invalid_utf8(tmp_path: Path) -> None:
    root = tmp_path / "invalid.build"
    root.write_bytes(b"[+script] startup-script = {\n\xff\n}\n")
    with pytest.raises(ParseDiagnostic, match="not valid UTF-8"):
        parse_ifs_file(root)


def test_parse_ifs_file_rejects_missing_include(tmp_path: Path) -> None:
    root = tmp_path / "root.build"
    root.write_text("[+include] missing.build\n", encoding="utf-8")
    with pytest.raises(ParseDiagnostic, match="file not found"):
        parse_ifs_file(root)


def test_parse_ifs_file_ignores_repeated_include_after_first_expansion(tmp_path: Path) -> None:
    root = tmp_path / "root.build"
    child = tmp_path / "child.build"
    root.write_text(
        "[+include] child.build\n"
        "[+include] child.build\n",
        encoding="utf-8",
    )
    child.write_text(
        "[+script] child-script = {\n"
        "  on -T child_t /proc/boot/childd\n"
        "}\n",
        encoding="utf-8",
    )
    ir = parse_ifs_file(root)
    assert [command.executable for command in ir.commands] == ["childd"]


def test_parse_ifs_file_skips_missing_optional_include(tmp_path: Path) -> None:
    root = tmp_path / "root.build"
    root.write_text(
        "[+include +optional] absent.build\n"
        "[+script] root-script = {\n"
        "  on -T root_t /proc/boot/rootd\n"
        "}\n",
        encoding="utf-8",
    )
    ir = parse_ifs_file(root)
    assert [command.executable for command in ir.commands] == ["rootd"]


def test_parse_ifs_file_honors_global_optional_include_mode(tmp_path: Path) -> None:
    root = tmp_path / "root.build"
    root.write_text(
        "[+optional]\n"
        "[+include]\n"
        "absent.build\n"
        "[-include]\n"
        "[+script] root-script = {\n"
        "  on -T root_t /proc/boot/rootd\n"
        "}\n",
        encoding="utf-8",
    )
    ir = parse_ifs_file(root)
    assert [command.executable for command in ir.commands] == ["rootd"]


def test_parse_ifs_file_resolves_explicit_search_attribute_and_mkifs_path(tmp_path: Path, monkeypatch) -> None:
    search = tmp_path / "search"
    search.mkdir()
    child = search / "child.build"
    child.write_text(
        "[+script] child-script = {\n"
        "  on -T child_t /proc/boot/childd\n"
        "}\n",
        encoding="utf-8",
    )
    root_search_attr = tmp_path / "search-attr.build"
    root_search_attr.write_text(
        f"[search={search}]\n"
        "[+include] child.build\n",
        encoding="utf-8",
    )
    assert [c.executable for c in parse_ifs_file(root_search_attr).commands] == ["childd"]

    monkeypatch.setenv("MKIFS_PATH", str(search))
    root_env = tmp_path / "mkifs-path.build"
    root_env.write_text("[+include] child.build\n", encoding="utf-8")
    assert [c.executable for c in parse_ifs_file(root_env).commands] == ["childd"]

    monkeypatch.setenv("SECPOL_CHILD_DIR", str(search))
    root_variable = tmp_path / "variable.build"
    root_variable.write_text("[+include] ${SECPOL_CHILD_DIR}/child.build\n", encoding="utf-8")
    assert [c.executable for c in parse_ifs_file(root_variable).commands] == ["childd"]

    second_search = tmp_path / "second-search"
    second_search.mkdir()
    second_child = second_search / "second.build"
    second_child.write_text(
        "[+script] second-script = {\n"
        "  on -T second_t /proc/boot/secondd\n"
        "}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PFS", ";")
    monkeypatch.setenv("MKIFS_PATH", f"{search};{second_search}")
    root_pfs = tmp_path / "pfs.build"
    root_pfs.write_text("[+include] second.build\n", encoding="utf-8")
    assert [c.executable for c in parse_ifs_file(root_pfs).commands] == ["secondd"]


def test_startup_script_external_modifier_overrides_internal_command_classification() -> None:
    ir = parse_ifs_text(
        "[+script] startup-script = {\n"
        "  [+external]\n"
        "  waitfor /dev/external\n"
        "  [-external] waitfor /dev/internal\n"
        "  [+external] display_msg external-display\n"
        "}\n",
        "external-modifier.ifs",
    )
    commands = [command for command in ir.commands if command.executable]
    assert [(c.executable, c.is_builtin) for c in commands] == [
        ("waitfor", False),
        ("waitfor", True),
        ("display_msg", False),
    ]


def test_parse_ifs_file_inherits_global_optional_for_one_shot_include(tmp_path: Path) -> None:
    root = tmp_path / "root.build"
    root.write_text(
        "[+optional]\n"
        "[+include] absent.build\n"
        "[+script] root-script = {\n"
        "  on -T root_t /proc/boot/rootd\n"
        "}\n",
        encoding="utf-8",
    )
    ir = parse_ifs_file(root)
    assert [command.executable for command in ir.commands] == ["rootd"]
