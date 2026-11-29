"""Adversarial V9 audit regression tests covering P0 & P1 fixes."""

from __future__ import annotations

from pathlib import Path

import pytest

from secpol_audit.checks import run_all_checks, run_ifs_checks
from secpol_audit.cli import main as cli_main
from secpol_audit.diff import diff_policies
from secpol_audit.ir import ParseDiagnostic
from secpol_audit.parser_ifs import parse_ifs_file, parse_ifs_text
from secpol_audit.parser_secpol import parse_secpol_file, parse_secpol_text, tokenize_secpol
from secpol_audit.paths import analyze_paths


def test_diff_detects_added_privileged_attach() -> None:
    old = parse_secpol_text("type ui_t;\n", "old.secpol")
    new = parse_secpol_text(
        "type ui_t;\nallow_attach ui_t /dev/mem;\n",
        "new.secpol",
    )
    res = diff_policies(old, new)
    assert res.has_privilege_expansion is True
    assert len(res.added_privileged_attaches) == 1
    assert res.added_privileged_attaches[0]["path"] == "/dev/mem"


def test_diff_detects_added_privileged_link_and_channel_connect() -> None:
    old = parse_secpol_text(
        """
        type ui_t;
        type can_hal_t;
        allow can_hal_t self:ability { nonroot io };
        allow_attach can_hal_t /dev/name/local/can_ctrl;
        """,
        "old.secpol",
    )
    new = parse_secpol_text(
        """
        type ui_t;
        type can_hal_t;
        allow can_hal_t self:ability { nonroot io };
        allow_attach can_hal_t /dev/name/local/can_ctrl;
        allow_link ui_t /dev/name/local/can_ctrl;
        allow ui_t can_hal_t : channel connect;
        """,
        "new.secpol",
    )
    res = diff_policies(old, new)
    assert res.has_privilege_expansion is True
    assert len(res.added_privileged_links) == 1
    assert len(res.added_privileged_channel_connects) == 1


def test_diff_detects_added_custom_class_permission_and_removed_priv_ability() -> None:
    old = parse_secpol_text(
        """
        class vehicle { read write };
        type a_t;
        type b_t;
        allow a_t self:ability io;
        """,
        "old.secpol",
    )
    new = parse_secpol_text(
        """
        class vehicle { read write };
        type a_t;
        type b_t;
        allow a_t b_t : vehicle write;
        """,
        "new.secpol",
    )
    res = diff_policies(old, new)
    assert res.has_privilege_expansion is True
    assert len(res.added_class_permissions) == 1
    assert len(res.removed_privileged_abilities) == 1


def test_diff_detects_new_sink_privilege_on_existing_chain() -> None:
    old = parse_secpol_text(
        """
        type low_t;
        type high_t;
        allow low_t self:ability settypeid:high_t;
        allow high_t self:ability io;
        """,
        "old.secpol",
    )
    new = parse_secpol_text(
        """
        type low_t;
        type high_t;
        allow low_t self:ability settypeid:high_t;
        allow high_t self:ability { io mem_phys };
        """,
        "new.secpol",
    )
    res = diff_policies(old, new)
    assert res.has_privilege_expansion is True
    assert len(res.added_escalation_chains) == 1


def test_paths_detects_unrestricted_settypeid() -> None:
    pol = parse_secpol_text(
        """
        type low_t;
        type hal_t;
        allow hal_t self:ability { nonroot mem_phys };
        allow low_t self:ability { nonroot settypeid };
        """,
        "unrestricted.secpol",
    )
    res = analyze_paths(pol)
    rule_ids = {f.rule_id for f in res.findings}
    assert "UNRESTRICTED_SETTYPEID" in rule_ids
    assert any(p.source == "low_t" and p.sink == "hal_t" for p in res.escalation_paths)


def test_paths_distinguishes_distinct_gain_priv_targets() -> None:
    pol = parse_secpol_text(
        """
        type a_t;
        type b_t;
        allow a_t self:ability { gain_priv:io settypeid:b_t };
        allow b_t self:ability { gain_priv:mem_phys };
        """,
        "gain_priv.secpol",
    )
    res = analyze_paths(pol)
    assert any(p.source == "a_t" and p.sink == "b_t" for p in res.escalation_paths)


def test_parser_blocks_include_path_traversal(tmp_path: Path) -> None:
    outside = tmp_path / "secret.secpol"
    outside.write_text("type leaked_t;\n", encoding="utf-8")
    pol_dir = tmp_path / "policy"
    pol_dir.mkdir()
    main_pol = pol_dir / "main.secpol"
    main_pol.write_text('include "../secret.secpol";\n', encoding="utf-8")

    with pytest.raises(ParseDiagnostic) as excinfo:
        parse_secpol_file(main_pol)
    assert excinfo.value.code == "PARSE_ERROR"
    assert "escapes policy root directory" in excinfo.value.message


def test_parser_handles_diamond_includes_cleanly(tmp_path: Path) -> None:
    (tmp_path / "c.secpol").write_text("type shared_t;\n", encoding="utf-8")
    (tmp_path / "b.secpol").write_text('include "c.secpol";\ntype b_t;\n', encoding="utf-8")
    (tmp_path / "d.secpol").write_text('include "c.secpol";\ntype d_t;\n', encoding="utf-8")
    root = tmp_path / "a.secpol"
    root.write_text('include "b.secpol";\ninclude "d.secpol";\n', encoding="utf-8")

    ir = parse_secpol_file(root)
    assert set(ir.types.keys()) == {"shared_t", "b_t", "d_t"}


def test_parser_handles_non_utf8_files_with_exit_code_2(tmp_path: Path) -> None:
    bad_secpol = tmp_path / "bad.secpol"
    bad_secpol.write_bytes(b"\xff\xfe\x00\x80")
    with pytest.raises(ParseDiagnostic) as excinfo:
        parse_secpol_file(bad_secpol)
    assert excinfo.value.code == "PARSE_ERROR"
    assert cli_main(["check", str(bad_secpol), "--no-secpolcompile"]) == 2

    bad_ifs = tmp_path / "bad.ifs"
    bad_ifs.write_bytes(b"\xff\xfe\x00\x80")
    with pytest.raises(ParseDiagnostic) as exc_ifs:
        parse_ifs_file(bad_ifs)
    assert exc_ifs.value.code == "PARSE_ERROR"


def test_parser_string_escape_unescaping() -> None:
    tokens, _ = tokenize_secpol('include "a\\tb\\nc";\n', "esc.secpol")
    assert tokens[1].kind == "STRING"
    assert tokens[1].value == "a\tb\nc"


def test_ifs_parser_combined_bool_arg_flags_and_empty_type_and_nested_blocks() -> None:
    ifs = parse_ifs_text(
        """
        boot = {
            nested = { ignored }
            still_boot
        }
        [+script] startup-script = {
            secpolpush /proc/boot/secpol.bin
            on -dT app_t -u 25:25 /proc/boot/app
        }
        """,
        "combined.ifs",
    )
    assert len(ifs.commands) == 2
    assert ifs.commands[1].on_type == "app_t"
    assert ifs.commands[1].on_user == "25:25"

    with pytest.raises(ParseDiagnostic) as excinfo:
        parse_ifs_text(
            '[+script] startup-script = {\n    on -T "" /proc/boot/app\n}\n',
            "empty_t.ifs",
        )
    assert excinfo.value.code == "PARSE_ERROR"


def test_checks_catches_same_line_pre_secpolpush_and_allows_daemon_uid_drop() -> None:
    pol = parse_secpol_text("type svc_t;\n", "p.secpol")
    ifs_same_line = parse_ifs_text(
        "[+script] startup-script = {\n    /proc/boot/early_svc; secpolpush /proc/boot/secpol.bin\n}\n",
        "same_line.ifs",
    )
    findings = run_ifs_checks(ifs_same_line, pol)
    assert any(f.rule_id == "PRE_SECPOLPUSH_LAUNCH" and f.metadata.get("executable") == "early_svc" for f in findings)

    ifs_daemon_u = parse_ifs_text(
        """
        [+script] startup-script = {
            secpolpush /proc/boot/secpol.bin
            on -T svc_t /proc/boot/my_daemon -U 25:25
        }
        """,
        "daemon_u.ifs",
    )
    findings_u = run_ifs_checks(ifs_daemon_u, pol)
    assert not any(f.rule_id == "ROOT_SERVICE_WITHOUT_UID_DROP" for f in findings_u)


def test_checks_allows_mount_point_only_policy_without_secpolpush() -> None:
    pol = parse_secpol_text("mount_point 0:0 0755 /dev;\n", "mp.secpol")
    ifs = parse_ifs_text(
        "[+script] startup-script = {\n    display_msg boot\n}\n",
        "mp.ifs",
    )
    findings, _ = run_all_checks(pol, ifs=ifs)
    assert not any(f.rule_id == "MISSING_SECPOLPUSH" for f in findings)
