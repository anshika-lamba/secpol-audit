"""Scoped, deterministic, fail-closed QNX Neutrino 8.0 `build.ifs` startup-script parser."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shlex

from secpol_audit.ir import IfsCommand, IfsIR, ParseDiagnostic, SourceSpan

IFS_BUILTINS = frozenset(
    {
        # QNX 8.0 mkifs startup-script internal commands. Utilities such as
        # sleep, echo, and pidin are external executables and must be audited.
        "display_msg",
        "waitfor",
        "procmgr_symlink",
        "reopen",
    }
)

# QNX `on` flags that consume a following argument
ON_ARG_FLAGS = frozenset(
    {"-T", "-u", "-U", "-g", "-p", "-C", "-R", "-W", "-w", "-n", "-r", "-t", "-f", "-e", "-l", "-m", "-P"}
)

# QNX `on` boolean flags
ON_BOOL_FLAGS = frozenset({"-d", "-k", "-s", "-h", "-i", "-c", "-S", "-X", "-v"})

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
SCRIPT_ATTR_RE = re.compile(r"\[[^\]]*\+script[^\]]*\]")
SCRIPT_HEADER_RE = re.compile(r"^(?:(?:\[[^\]]*\]\s*)*)(startup-script|\.script|[A-Za-z0-9_.-]+)\s*=\s*(.*)$")


def _strip_comment_and_split_commands(line: str, source_path: str, line_no: int) -> list[tuple[str, int]]:
    """Strip unquoted `#` comments and split `;`-separated commands while validating quotes."""
    commands: list[tuple[str, int]] = []
    buf: list[str] = []
    quote: str | None = None
    quote_col = 1
    cmd_start_col: int | None = None
    i = 0
    n = len(line)

    while i < n:
        ch = line[i]
        col = i + 1

        if quote is not None:
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(ch)
                buf.append(line[i + 1])
                i += 2
                continue
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue

        if ch == "#":
            break

        if ch in ('"', "'"):
            if cmd_start_col is None:
                cmd_start_col = col
            quote = ch
            quote_col = col
            buf.append(ch)
            i += 1
            continue

        if ch == ";":
            segment = "".join(buf).strip()
            if segment:
                commands.append((segment, cmd_start_col or 1))
            buf = []
            cmd_start_col = None
            i += 1
            continue

        if ch not in (" ", "\t", "\r") and cmd_start_col is None:
            cmd_start_col = col
        buf.append(ch)
        i += 1

    if quote is not None:
        raise ParseDiagnostic(
            "PARSE_ERROR",
            f"Unterminated {quote} quote in startup-script line",
            SourceSpan(file=source_path, line=line_no, col=quote_col, snippet=line.rstrip("\r\n")),
        )

    segment = "".join(buf).strip()
    if segment:
        commands.append((segment, cmd_start_col or 1))
    return commands


def _tokenize_shell_cmd(cmd: str, source_path: str, line_no: int, base_col: int, raw_line: str) -> list[str]:
    """Quote-aware shell command tokenizer for QNX startup-script lines."""
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    in_token = False
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        if quote is not None:
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(cmd[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            i += 1
            continue

        if ch in (" ", "\t"):
            if in_token:
                tokens.append("".join(buf))
                buf = []
                in_token = False
            i += 1
            continue

        if ch in ('"', "'"):
            quote = ch
            in_token = True
            i += 1
            continue

        if ch == "&" and not in_token:
            tokens.append("&")
            i += 1
            continue

        if ch == "&" and i == n - 1:
            if in_token:
                tokens.append("".join(buf))
                buf = []
                in_token = False
            tokens.append("&")
            i += 1
            continue

        buf.append(ch)
        in_token = True
        i += 1

    if quote is not None:
        raise ParseDiagnostic(
            "PARSE_ERROR",
            f"Unterminated {quote} quote in startup-script command",
            SourceSpan(file=source_path, line=line_no, col=base_col, snippet=raw_line.rstrip("\r\n")),
        )

    if in_token:
        tokens.append("".join(buf))
    return tokens


def _parse_on_command(
    tokens: list[str],
    raw: str,
    span: SourceSpan,
    background: bool,
    force_external: bool = False,
) -> IfsCommand:
    """Parse a QNX `on` invocation supporting arbitrary flag order."""
    on_type: str | None = None
    on_user: str | None = None
    idx = 1
    n = len(tokens)

    while idx < n:
        tok = tokens[idx]
        if tok == "--":
            idx += 1
            break
        if not tok.startswith("-") or tok == "-":
            break

        # Attached -T<type> or -u<uid:gid>
        if tok.startswith("-T") and len(tok) > 2:
            on_type = tok[2:]
            idx += 1
            continue
        if tok.startswith("-u") and len(tok) > 2:
            on_user = tok[2:]
            idx += 1
            continue

        if tok == "-T":
            if idx + 1 >= n or tokens[idx + 1].startswith("-") or not tokens[idx + 1].strip():
                raise ParseDiagnostic(
                    "PARSE_ERROR",
                    "Flag '-T' in 'on' command requires a security type argument",
                    span,
                )
            on_type = tokens[idx + 1]
            idx += 2
            continue

        if tok in ON_ARG_FLAGS:
            if idx + 1 >= n:
                raise ParseDiagnostic(
                    "PARSE_ERROR",
                    f"Flag '{tok}' in 'on' command requires an argument",
                    span,
                )
            if tok == "-u":
                on_user = tokens[idx + 1]
            idx += 2
            continue

        if tok in ON_BOOL_FLAGS:
            idx += 1
            continue

        # Allow combined short flags like `-ds` if all chars are known boolean flags
        if len(tok) > 2 and all(f"-{c}" in ON_BOOL_FLAGS for c in tok[1:]):
            idx += 1
            continue


        # Allow combined boolean + trailing argument flag like -dT mytype or -du 25:25
        if (
            len(tok) > 2
            and all(f"-{c}" in ON_BOOL_FLAGS for c in tok[1:-1])
            and f"-{tok[-1]}" in ON_ARG_FLAGS
        ):
            tail_flag = f"-{tok[-1]}"
            if idx + 1 >= n or (tail_flag == "-T" and (tokens[idx + 1].startswith("-") or not tokens[idx + 1].strip())):
                raise ParseDiagnostic(
                    "PARSE_ERROR",
                    f"Flag '{tail_flag}' in 'on' command requires a non-empty argument",
                    span,
                )
            if tail_flag == "-T":
                on_type = tokens[idx + 1]
            elif tail_flag == "-u":
                on_user = tokens[idx + 1]
            idx += 2
            continue
        raise ParseDiagnostic(
            "UNSUPPORTED_CONSTRUCT",
            f"Unsupported flag '{tok}' in QNX 'on' command",
            span,
        )

    if idx >= n:
        raise ParseDiagnostic(
            "PARSE_ERROR",
            "'on' command is missing a target executable",
            span,
        )

    # Skip any VAR=VAL right before executable
    while idx < n and ENV_ASSIGN_RE.match(tokens[idx]):
        idx += 1
    if idx >= n:
        raise ParseDiagnostic(
            "PARSE_ERROR",
            "'on' command is missing a target executable after environment assignments",
            span,
        )

    exe_path = tokens[idx]
    exe_name = os.path.basename(exe_path)
    is_secpolpush = exe_name == "secpolpush"
    is_builtin = exe_name in IFS_BUILTINS and not is_secpolpush and not force_external

    return IfsCommand(
        raw=raw,
        tokens=tuple(tokens),
        span=span,
        is_secpolpush=is_secpolpush,
        secpolpush_args=tuple(tokens[idx + 1 :]) if is_secpolpush else (),
        is_on=True,
        on_type=on_type,
        on_user=on_user,
        executable=exe_name,
        executable_path=exe_path,
        is_builtin=is_builtin,
        background=background,
    )


def _parse_script_command(
    cmd: str,
    source_path: str,
    line_no: int,
    col: int,
    raw_line: str,
    force_external: bool = False,
) -> IfsCommand | None:
    tokens = _tokenize_shell_cmd(cmd, source_path, line_no, col, raw_line)
    if not tokens:
        return None

    background = False
    if tokens[-1] == "&":
        background = True
        tokens = tokens[:-1]
    if not tokens:
        return None

    span = SourceSpan(
        file=source_path,
        line=line_no,
        col=col,
        end_line=line_no,
        end_col=col + len(cmd),
        snippet=raw_line.rstrip("\r\n"),
    )

    # Pure environment assignment(s) like `PATH=/proc/boot:/bin`
    idx = 0
    while idx < len(tokens) and ENV_ASSIGN_RE.match(tokens[idx]):
        idx += 1
    if idx == len(tokens):
        return IfsCommand(
            raw=cmd,
            tokens=tuple(tokens),
            span=span,
            is_secpolpush=False,
            secpolpush_args=(),
            is_on=False,
            on_type=None,
            on_user=None,
            executable=None,
            executable_path=None,
            is_builtin=True,
            background=background,
        )

    effective_tokens = tokens[idx:]
    head = effective_tokens[0]
    head_base = os.path.basename(head)

    if head_base == "secpolpush":
        return IfsCommand(
            raw=cmd,
            tokens=tuple(tokens),
            span=span,
            is_secpolpush=True,
            secpolpush_args=tuple(effective_tokens[1:]),
            is_on=False,
            on_type=None,
            on_user=None,
            executable="secpolpush",
            executable_path=head,
            is_builtin=False,
            background=background,
        )

    if head_base == "on":
        return _parse_on_command(effective_tokens, cmd, span, background, force_external)

    is_builtin = head_base in IFS_BUILTINS and not force_external
    return IfsCommand(
        raw=cmd,
        tokens=tuple(tokens),
        span=span,
        is_secpolpush=False,
        secpolpush_args=(),
        is_on=False,
        on_type=None,
        on_user=None,
        executable=head_base,
        executable_path=head,
        is_builtin=is_builtin,
        background=background,
    )


def _parse_script_segment(
    segment: str,
    source_path: str,
    line_no: int,
    col: int,
    raw_line: str,
    external_mode: dict[str, bool],
) -> IfsCommand | None:
    """Apply QNX startup-script external modifiers before parsing a command."""
    modifier = re.match(r"^\[([^\]]*)\]\s*(.*)$", segment.strip())
    if modifier is None:
        return _parse_script_command(
            segment, source_path, line_no, col, raw_line, external_mode["enabled"]
        )
    modifier_text, command_text = modifier.groups()
    tokens = modifier_text.split()
    enable = "+external" in tokens
    disable = "-external" in tokens
    if enable and disable:
        raise ParseDiagnostic(
            "UNSUPPORTED_CONSTRUCT",
            "Conflicting +external and -external modifiers on one startup-script line",
            SourceSpan(file=source_path, line=line_no, col=col, snippet=raw_line.rstrip("\r\n")),
        )
    if any(token in ("?+external", "?-external") for token in tokens):
        raise ParseDiagnostic(
            "UNSUPPORTED_CONSTRUCT",
            "Conditional external modifiers are not supported",
            SourceSpan(file=source_path, line=line_no, col=col, snippet=raw_line.rstrip("\r\n")),
        )
    if not command_text.strip():
        if enable:
            external_mode["enabled"] = True
        elif disable:
            external_mode["enabled"] = False
        return None
    force_external = True if enable else (False if disable else external_mode["enabled"])
    return _parse_script_command(
        command_text.strip(), source_path, line_no, col, raw_line, force_external
    )


def parse_ifs_text(text: str, source_path: str = "<memory>") -> IfsIR:
    """Parse QNX 8.0 `build.ifs` text, extracting and validating startup-script blocks."""
    lines = text.splitlines()
    ir = IfsIR(source_path=source_path)

    in_script = False
    script_open_line = 0
    script_open_col = 1
    pending_script_attr = False
    other_block_depth = 0
    external_mode = {"enabled": False}

    i = 0
    total = len(lines)
    while i < total:
        raw_line = lines[i]
        line_no = i + 1
        stripped = raw_line.strip()

        if not in_script:
            if not stripped or stripped.startswith("#"):
                i += 1
                continue

            if other_block_depth > 0:
                q_ch: str | None = None
                for ch in stripped:
                    if q_ch is not None:
                        if ch == q_ch:
                            q_ch = None
                        continue
                    if ch == "#":
                        break
                    if ch in ('"', "'"):
                        q_ch = ch
                    elif ch == "{":
                        other_block_depth += 1
                    elif ch == "}":
                        other_block_depth = max(0, other_block_depth - 1)
                i += 1
                continue

            # Check if line has [+script] attribute (either standalone or on the header line)
            has_script_attr = bool(SCRIPT_ATTR_RE.search(stripped))

            # Standalone `[+script]` line followed by `startup-script = {` on next line
            if has_script_attr and "=" not in stripped:
                pending_script_attr = True
                i += 1
                continue

            m = SCRIPT_HEADER_RE.match(stripped)
            if m:
                block_name = m.group(1)
                rhs = m.group(2).strip()
                is_startup_script = has_script_attr or pending_script_attr or block_name in ("startup-script", ".script")
                pending_script_attr = False

                if is_startup_script:
                    ir.has_startup_script = True
                    # Must open `{` on this line or the immediately following non-blank line
                    if rhs.startswith("{"):
                        in_script = True
                        script_open_line = line_no
                        script_open_col = raw_line.find("{") + 1
                        after_brace = rhs[1:].strip()
                        if after_brace:
                            # Handle single-line `startup-script = { cmd; }`
                            if "}" in after_brace:
                                inner, _ = after_brace.split("}", 1)
                                for seg, seg_col in _strip_comment_and_split_commands(inner, source_path, line_no):
                                    cmd_obj = _parse_script_segment(seg, source_path, line_no, seg_col, raw_line, external_mode)
                                    if cmd_obj is not None:
                                        ir.commands.append(cmd_obj)
                                        if cmd_obj.is_secpolpush:
                                            ir.secpolpush_lines.append(line_no)
                                in_script = False
                            else:
                                for seg, seg_col in _strip_comment_and_split_commands(after_brace, source_path, line_no):
                                    cmd_obj = _parse_script_segment(seg, source_path, line_no, seg_col, raw_line, external_mode)
                                    if cmd_obj is not None:
                                        ir.commands.append(cmd_obj)
                                        if cmd_obj.is_secpolpush:
                                            ir.secpolpush_lines.append(line_no)
                        i += 1
                        continue

                    if rhs == "":
                        # Check if next non-empty line is `{`
                        j = i + 1
                        while j < total and not lines[j].strip():
                            j += 1
                        if j < total and lines[j].strip().startswith("{"):
                            in_script = True
                            script_open_line = j + 1
                            script_open_col = lines[j].find("{") + 1
                            i = j + 1
                            continue

                    raise ParseDiagnostic(
                        "PARSE_ERROR",
                        f"Malformed startup-script block '{block_name}': expected '{{' after '='",
                        SourceSpan(file=source_path, line=line_no, col=1, snippet=raw_line),
                    )
                else:
                    # Other inline block like `boot = { ... }` or `/etc/foo = { ... }`
                    if rhs.startswith("{"):
                        depth = 0
                        q_ch = None
                        for ch in rhs:
                            if q_ch is not None:
                                if ch == q_ch:
                                    q_ch = None
                                continue
                            if ch == "#":
                                break
                            if ch in ('"', "'"):
                                q_ch = ch
                            elif ch == "{":
                                depth += 1
                            elif ch == "}":
                                depth = max(0, depth - 1)
                        other_block_depth = depth
                    i += 1
                    continue

            # Reset pending `[+script]` if an unexpected line appeared
            if pending_script_attr:
                raise ParseDiagnostic(
                    "PARSE_ERROR",
                    "Expected '<name> = {' following '[+script]' attribute",
                    SourceSpan(file=source_path, line=line_no, col=1, snippet=raw_line),
                )

            i += 1
            continue

        # Inside startup-script = { ... }
        # Handle backslash line continuation
        combined_line = raw_line
        start_line_no = line_no
        while combined_line.rstrip().endswith("\\") and i + 1 < total:
            combined_line = combined_line.rstrip()[:-1] + " " + lines[i + 1].lstrip()
            i += 1

        # Check for closing `}` (outside quotes/comments)
        stripped_in = combined_line.strip()
        if stripped_in == "}":
            in_script = False
            i += 1
            continue

        # Handle closing `}` at end of line after a command (rare, e.g. `slogger2 }`)
        if stripped_in.startswith("}"):
            in_script = False
            i += 1
            continue

        # Detect stray nested `{` outside quotes/comments
        cmd_segments = _strip_comment_and_split_commands(combined_line, source_path, start_line_no)
        for seg, seg_col in cmd_segments:
            if seg == "}":
                in_script = False
                break
            if seg.endswith("}"):
                inner = seg[:-1].strip()
                if inner:
                    cmd_obj = _parse_script_segment(inner, source_path, start_line_no, seg_col, raw_line, external_mode)
                    if cmd_obj is not None:
                        ir.commands.append(cmd_obj)
                        if cmd_obj.is_secpolpush:
                            ir.secpolpush_lines.append(start_line_no)
                in_script = False
                break
            cmd_obj = _parse_script_segment(seg, source_path, start_line_no, seg_col, raw_line, external_mode)
            if cmd_obj is not None:
                ir.commands.append(cmd_obj)
                if cmd_obj.is_secpolpush:
                    ir.secpolpush_lines.append(start_line_no)

        i += 1

    if in_script:
        raise ParseDiagnostic(
            "PARSE_ERROR",
            "Unterminated startup-script '{' block (missing closing '}')",
            SourceSpan(
                file=source_path,
                line=script_open_line,
                col=script_open_col,
                snippet=lines[script_open_line - 1] if 1 <= script_open_line <= len(lines) else "",
            ),
        )

    return ir


_BUILD_ATTR_LINE_RE = re.compile(r"^\s*\[([^\]]*)\]\s*(.*?)\s*$")
_MAX_INCLUDE_DEPTH = 32
_MAX_INCLUDE_FILES = 128
_MAX_INCLUDE_BYTES = 8 * 1024 * 1024


def _buildfile_brace_delta(line: str, *, inside_block: bool) -> int:
    """Count structural braces; inline-file contents do not treat # as a comment."""
    quote: str | None = None
    delta = 0
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            i += 2
            continue
        if not inside_block:
            if quote is not None:
                if ch == quote:
                    quote = None
                i += 1
                continue
            if ch in ('"', "'"):
                quote = ch
                i += 1
                continue
            if ch == "#" and (i == 0 or line[i - 1].isspace()):
                break
        if ch == "{":
            delta += 1
        elif ch == "}":
            delta -= 1
        i += 1
    return delta


def _include_path_from_line(raw_line: str, source: Path, line_no: int) -> tuple[str | None, bool | None]:
    """Return (include path, include-mode change) for a top-level mkifs line."""
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#"):
        return None, None
    match = _BUILD_ATTR_LINE_RE.match(stripped)
    if not match:
        return None, None
    attrs, rest = match.groups()
    tokens = attrs.split()
    has_enable = "+include" in tokens
    has_disable = "-include" in tokens
    if has_enable and has_disable:
        raise ParseDiagnostic(
            "UNSUPPORTED_CONSTRUCT",
            "Conflicting +include and -include attributes on one mkifs line",
            SourceSpan(file=str(source), line=line_no, col=1, snippet=raw_line),
        )
    if any(token in ("?+include", "?-include") for token in tokens):
        raise ParseDiagnostic(
            "UNSUPPORTED_CONSTRUCT",
            "Conditional ?include attributes are not supported by the static include resolver",
            SourceSpan(file=str(source), line=line_no, col=1, snippet=raw_line),
        )
    # An attribute with a file on the same line is one-shot; an attribute-only
    # line changes the global setting until the opposite attribute is seen.
    mode_change = True if has_enable and not rest else (False if has_disable else None)
    if has_disable or not has_enable:
        return None, mode_change
    if rest:
        try:
            parts = shlex.split(rest, comments=True, posix=True)
        except ValueError as exc:
            raise ParseDiagnostic(
                "PARSE_ERROR",
                f"Malformed quoted mkifs include path: {exc}",
                SourceSpan(file=str(source), line=line_no, col=1, snippet=raw_line),
            ) from exc
        if len(parts) != 1:
            if has_enable:
                raise ParseDiagnostic(
                    "UNSUPPORTED_CONSTRUCT",
                    "A [+include] directive must name exactly one buildfile",
                    SourceSpan(file=str(source), line=line_no, col=1, snippet=raw_line),
                )
            return None, mode_change
        return parts[0], mode_change
    return None, mode_change




def _include_options_from_line(
    raw_line: str, source: Path, line_no: int
) -> tuple[bool | None, bool | None, list[Path] | None]:
    """Return one-shot optional, global optional change, and one-shot/global search paths."""
    stripped = raw_line.strip()
    match = _BUILD_ATTR_LINE_RE.match(stripped)
    if not match:
        return None, None, None
    attrs, rest = match.groups()
    tokens = attrs.split()
    plus_optional = "+optional" in tokens
    minus_optional = "-optional" in tokens
    if plus_optional and minus_optional:
        raise ParseDiagnostic(
            "UNSUPPORTED_CONSTRUCT",
            "Conflicting +optional and -optional attributes on one mkifs line",
            SourceSpan(file=str(source), line=line_no, col=1, snippet=raw_line),
        )
    one_shot_optional = (True if plus_optional else False) if rest and (plus_optional or minus_optional) else None
    global_optional_change = (True if plus_optional else False) if not rest and (plus_optional or minus_optional) else None

    search_token = next((token for token in tokens if token.startswith("search=")), None)
    search_paths: list[Path] | None = None
    if search_token is not None:
        value = search_token.split("=", 1)[1]
        expanded = os.path.expanduser(os.path.expandvars(value))
        if "$" in expanded:
            raise ParseDiagnostic(
                "UNSUPPORTED_CONSTRUCT",
                f"Variable-based mkifs search path '{value}' cannot be resolved statically",
                SourceSpan(file=str(source), line=line_no, col=1, snippet=raw_line),
            )
        search_paths = [Path(part).expanduser() for part in expanded.split(_mkifs_path_separator()) if part]
    return one_shot_optional, global_optional_change, search_paths


def _mkifs_path_separator() -> str:
    """Use QNX's PFS separator override, falling back to the host path separator."""
    return os.environ.get("PFS") or os.pathsep


def _default_mkifs_search_paths() -> list[Path]:
    """Use the host's MKIFS_PATH when present, as mkifs does by default."""
    raw = os.environ.get("MKIFS_PATH", "")
    if not raw:
        return []
    separator = _mkifs_path_separator()
    return [Path(os.path.expanduser(os.path.expandvars(part))) for part in raw.split(separator) if part]


def parse_ifs_file(
    path: str | Path, *, workspace_root: str | Path | None = None
) -> IfsIR:
    """Parse a QNX 8.0 buildfile and recursively process [+include] buildfiles.

    Includes are expanded in-place, matching mkifs stream order. Resolution
    checks the working directory, explicit search paths, MKIFS_PATH, and the
    including file's directory. Defined host variables are expanded; unresolved
    variables and unsupported conditional/rootdir forms fail closed.
    """
    root = Path(path).expanduser()
    if not root.exists():
        raise ParseDiagnostic(
            "PARSE_ERROR",
            f"Unable to read IFS file: file does not exist: {root}",
            SourceSpan(file=str(root), line=1, col=1),
        )
    root = root.resolve()
    allowed_root = Path(workspace_root).resolve() if workspace_root is not None else None
    if allowed_root is not None:
        try:
            root.relative_to(allowed_root)
        except ValueError as exc:
            raise ParseDiagnostic(
                "UNSUPPORTED_CONSTRUCT",
                f"IFS root '{root}' escapes workspace root '{allowed_root}'",
                SourceSpan(file=str(root), line=1, col=1),
            ) from exc
    active: list[Path] = []
    seen: set[Path] = set()
    budget = {"files": 0, "bytes": 0}
    include_mode = {"enabled": False}
    optional_mode = {"enabled": False}
    global_search_paths = _default_mkifs_search_paths()

    def visit(current: Path) -> tuple[list[IfsCommand], bool]:
        current = current.resolve()
        if allowed_root is not None:
            try:
                current.relative_to(allowed_root)
            except ValueError as exc:
                raise ParseDiagnostic(
                    "UNSUPPORTED_CONSTRUCT",
                    f"mkifs include '{current}' escapes workspace root '{allowed_root}'",
                    SourceSpan(file=str(current), line=1, col=1),
                ) from exc
        if current in active:
            chain = " -> ".join(str(p) for p in (*active, current))
            raise ParseDiagnostic(
                "PARSE_ERROR",
                f"Circular mkifs [+include] detected: {chain}",
                SourceSpan(file=str(current), line=1, col=1),
            )
        if current in seen:
            # QNX mkifs ignores a repeated inclusion after its first processing.
            return [], False
        if len(active) >= _MAX_INCLUDE_DEPTH:
            raise ParseDiagnostic(
                "UNSUPPORTED_CONSTRUCT",
                f"mkifs include nesting exceeds the static-analysis limit ({_MAX_INCLUDE_DEPTH})",
                SourceSpan(file=str(current), line=1, col=1),
            )
        budget["files"] += 1
        if budget["files"] > _MAX_INCLUDE_FILES:
            raise ParseDiagnostic(
                "UNSUPPORTED_CONSTRUCT",
                f"mkifs include count exceeds the static-analysis limit ({_MAX_INCLUDE_FILES})",
                SourceSpan(file=str(current), line=1, col=1),
            )
        try:
            raw = current.read_bytes()
        except OSError as exc:
            raise ParseDiagnostic(
                "PARSE_ERROR",
                f"Unable to read included IFS file: {exc}",
                SourceSpan(file=str(current), line=1, col=1),
            ) from exc
        budget["bytes"] += len(raw)
        if budget["bytes"] > _MAX_INCLUDE_BYTES:
            raise ParseDiagnostic(
                "UNSUPPORTED_CONSTRUCT",
                f"Combined mkifs buildfiles exceed the static-analysis limit ({_MAX_INCLUDE_BYTES} bytes)",
                SourceSpan(file=str(current), line=1, col=1),
            )
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            line_no = raw[:exc.start].count(b"\n") + 1
            raise ParseDiagnostic(
                "PARSE_ERROR",
                f"IFS file is not valid UTF-8 (byte offset {exc.start})",
                SourceSpan(file=str(current), line=line_no, col=1),
            ) from exc

        seen.add(current)
        active.append(current)
        try:
            own_ir = parse_ifs_text(text, str(current))
            own_by_line: dict[int, list[IfsCommand]] = {}
            for command in own_ir.commands:
                own_by_line.setdefault(command.span.line, []).append(command)
            children_by_line: dict[int, list[IfsCommand]] = {}
            brace_depth = 0
            lines = text.splitlines()
            for line_no, raw_line in enumerate(lines, start=1):
                if brace_depth == 0:
                    include_path, mode_change = _include_path_from_line(raw_line, current, line_no)
                    one_shot_optional, optional_change, one_shot_search_paths = _include_options_from_line(
                        raw_line, current, line_no
                    )
                    if mode_change is not None:
                        include_mode["enabled"] = mode_change
                    if optional_change is not None:
                        optional_mode["enabled"] = optional_change
                    if one_shot_search_paths is not None and not _BUILD_ATTR_LINE_RE.match(raw_line.strip()).group(2).strip():
                        global_search_paths[:] = one_shot_search_paths
                    # In global include mode, each subsequent file-spec line is
                    # included until [-include]. Attribute-only lines are not paths.
                    if include_path is None and include_mode["enabled"]:
                        stripped = raw_line.strip()
                        if stripped and not stripped.startswith("#"):
                            attr_match = _BUILD_ATTR_LINE_RE.match(stripped)
                            file_spec = attr_match.group(2).strip() if attr_match else stripped
                            if file_spec:
                                try:
                                    parts = shlex.split(file_spec, comments=True, posix=True)
                                except ValueError as exc:
                                    raise ParseDiagnostic(
                                        "PARSE_ERROR",
                                        f"Malformed quoted mkifs include path: {exc}",
                                        SourceSpan(file=str(current), line=line_no, col=1, snippet=raw_line),
                                    ) from exc
                                if len(parts) != 1:
                                    raise ParseDiagnostic(
                                        "UNSUPPORTED_CONSTRUCT",
                                        "Global [+include] expects one explicit buildfile path per line",
                                        SourceSpan(file=str(current), line=line_no, col=1, snippet=raw_line),
                                    )
                                include_path = parts[0]
                    if include_path is not None:
                        if include_path.startswith("@"):
                            raise ParseDiagnostic(
                                "UNSUPPORTED_CONSTRUCT",
                                f"Macro-based mkifs include path '{include_path}' cannot be resolved statically",
                                SourceSpan(file=str(current), line=line_no, col=1, snippet=raw_line),
                            )
                        expanded_include = os.path.expanduser(os.path.expandvars(include_path))
                        if "$" in expanded_include:
                            raise ParseDiagnostic(
                                "UNSUPPORTED_CONSTRUCT",
                                f"Variable-based mkifs include path '{include_path}' cannot be resolved statically",
                                SourceSpan(file=str(current), line=line_no, col=1, snippet=raw_line),
                            )
                        candidate = Path(expanded_include)
                        if candidate.is_absolute():
                            candidates = [candidate]
                        else:
                            effective_search = one_shot_search_paths if one_shot_search_paths is not None else global_search_paths
                            candidates = [Path.cwd() / candidate]
                            candidates.extend(search_dir / candidate for search_dir in effective_search)
                            candidates.append(current.parent / candidate)
                        resolved = next((item.resolve() for item in candidates if item.is_file()), None)
                        if resolved is None:
                            optional = one_shot_optional if one_shot_optional is not None else optional_mode["enabled"]
                            if optional:
                                continue
                            raise ParseDiagnostic(
                                "PARSE_ERROR",
                                f"mkifs [+include] file not found: '{include_path}'",
                                SourceSpan(file=str(current), line=line_no, col=1, snippet=raw_line),
                            )
                        child_commands, child_has_script = visit(resolved)
                        children_by_line.setdefault(line_no, []).extend(child_commands)
                        own_ir.has_startup_script = own_ir.has_startup_script or child_has_script
                brace_depth = max(0, brace_depth + _buildfile_brace_delta(raw_line, inside_block=brace_depth > 0))

            merged: list[IfsCommand] = []
            for line_no in range(1, len(lines) + 1):
                merged.extend(own_by_line.get(line_no, []))
                merged.extend(children_by_line.get(line_no, []))
            return merged, own_ir.has_startup_script
        finally:
            active.pop()

    commands, has_script = visit(root)
    ir = IfsIR(source_path=str(root), has_startup_script=has_script, commands=commands)
    ir.secpolpush_lines = [cmd.span.line for cmd in commands if cmd.is_secpolpush]
    return ir
