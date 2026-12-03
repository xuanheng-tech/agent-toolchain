"""Authoritative AGY PreToolUse guard for formal Research Workspace sessions.

Architecture & Trust Boundary:
  - Outer layer (this guard): cooperative fence enforced by a trusted AGY client's
    PreToolUse hook (`~/.gemini/config/hooks.json`). It is NOT full kernel isolation
    of the outer AGY process itself and MUST NOT be extended to untrusted clients.
  - Inner layer (`_session-exec` -> `/usr/bin/bwrap`): kernel-isolated compute sandbox
    (`--unshare-all`, `--unshare-net`, `--tmpfs /`, whitelist bind mounts).

Identity is bound exclusively via kernel `/proc` ancestor lineage (including `/proc/<pid>/cmdline`
detection of Research Workspace `--settings` markers) matching an HMAC-signed session record
in `<state_root>/sessions/<session_id>.json` (`pid`, `boot_id`, `start_ticks`, `/proc/<pid>/exe`,
`settings_path`, and `hook_fingerprint`). Environment variables are never trusted as credentials:
  - Genuine non-research sessions (Canonical Read-only / Managed Worktree) receive immediate
    `{"decision": "allow"}` with zero interference.
  - Auth-failed Research Workspace sessions NEVER downgrade to `allow` (fail closed).
  - Active Research Workspace sessions enforce strict default-deny across all tools:
      * Pure UI tools (`ask_question`, `update_steps`): allow.
      * Read tools (`read_file`, `view_file`, `view_file_outline`, `view_code_item`,
        `find_by_name`, `grep_search`, `list_dir`): strictly inside `work_dir` or
        `readonly_dir` with `O_NOFOLLOW`, zero symlinks (including inside scanned
        directories), zero hardlinks (`st_nlink == 1`), canonical path `overwrite`,
        and blocked while any `active_execution`/`active_delivery` is in flight.
      * Write tools (`write_file`, `edit_file`, `write_to_file`, `replace_file_content`,
        `multi_replace_file_content`, `delete_file`, `edit_notebook`, `apply_patch`):
        strictly inside `work_dir` only, zero symlinks/hardlinks, canonical path `overwrite`,
        strictly forbidding `.agents`, `.gemini`, `.agent`, `_agents`, `_agent`, `.git`
        subtrees, and blocked while any `active_execution`/`active_delivery` is in flight.
      * Shell tool (`run_command`): forbids `IsDaemon`, validates optional `Cwd`, refuses
        concurrent execution/delivery, and rewrites `CommandLine` via `overwrite` to invoke
        `research-workspace _session-exec`.
      * All other tools (`send_command_input`, `manage_task`, `search_web`,
        `read_url_content`, `run_workflow`, `invoke_subagent`, `define_subagent`,
        `manage_subagents`, `send_message`, `swarm`, `schedule`, `browser_*`, `mcp_*`,
        and any unknown tool): hard deny.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import sys
from typing import IO, Any

from agent_toolchain import __version__, drive_fetch
from agent_toolchain.artifact_delivery import is_protected_or_sensitive_path
from agent_toolchain.research_workspace import (
    FORBIDDEN_WORKSPACE_DIRS,
    StorageConfig,
    WorkspaceError,
    _assert_no_symlink_components,
    _file_lock,
    _has_git_checkout_marker,
    _is_unbounded_home_scope,
    _workspace_paths,
    find_matching_ancestor_session,
    is_process_identity_alive,
    is_safe_owner_and_mode,
    load_and_verify_workspace,
    verify_workspace_no_customization_dirs,
)

TOOL_VERSION = __version__
GUARD_HOOK_PROTOCOL = "research-guard-hook/v1"
GUARD_HOOK_PROTOCOL_VERSION = 1

UI_ONLY_TOOLS = frozenset(
    {
        "ask_question",
        "update_steps",
        "AskUserQuestion",
        "TodoRead",
        "TodoWrite",
        "TaskList",
        "TaskGet",
        "todo_read",
        "todo_write",
    }
)

READ_FILE_TOOLS = frozenset(
    {
        "read_file",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "Read",
        "NotebookRead",
        "hashline_read",
    }
)
READ_DIR_TOOLS = frozenset(
    {
        "find_by_name",
        "grep_search",
        "list_dir",
        "Glob",
        "Grep",
        "LS",
        "grep",
        "search_tool",
    }
)
READ_TOOLS = READ_FILE_TOOLS | READ_DIR_TOOLS

WRITE_TOOLS = frozenset(
    {
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "delete_file",
        "edit_notebook",
        "apply_patch",
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
        "EditNotebook",
        "StrReplace",
        "search_replace",
        "hashline_edit",
        "write",
    }
)

SHELL_TOOLS = frozenset(
    {
        "run_command",
        "Bash",
        "Shell",
        "exec_command",
        "run_terminal_command",
    }
)

NOTEBOOK_WRITE_TOOLS = frozenset({"edit_notebook", "NotebookEdit", "EditNotebook"})
NOTEBOOK_READ_TOOLS = frozenset({"NotebookRead"})

READ_PATH_KEYS = (
    "Path",
    "AbsolutePath",
    "DirectoryPath",
    "SearchPath",
    "SearchDirectory",
    "TargetFile",
    "File",
    "path",
    "file_path",
    "notebook_path",
    "dir",
    "directory",
    "root",
)
WRITE_PATH_KEYS = ("Path", "AbsolutePath", "TargetFile", "file_path", "path", "target_file")
NOTEBOOK_PATH_KEYS = ("Path", "TargetNotebook", "notebook_path", "target_notebook", "file_path", "path")
FORBIDDEN_WRITE_DIRS = FORBIDDEN_WORKSPACE_DIRS

# Known path-carrying parameter names across file/dir/shell tools; any key in this set
# that is NOT explicitly validated for the invoked tool is refused fail-closed.
_KNOWN_PATH_ARG_KEYS = frozenset(
    {
        *READ_PATH_KEYS,
        *WRITE_PATH_KEYS,
        *NOTEBOOK_PATH_KEYS,
        "Cwd",
        "cwd",
        "file",
        "FilePath",
        "DirPath",
        "TargetPath",
        "TargetDir",
        "TargetDirectory",
        "WorkingDir",
        "WorkingDirectory",
        "working_dir",
        "working_directory",
        "WorkDir",
        "work_dir",
        "DestPath",
        "dest_path",
        "DestinationPath",
        "destination_path",
        "SourcePath",
        "source_path",
        "Root",
    }
)

_PATCH_TARGET_RE = re.compile(
    r"^\*\*\*\s+(?:Update File|Add File|Delete File|Move to):\s*(.+?)\s*$",
    re.MULTILINE,
)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


@dataclass(frozen=True)
class GuardConfig:
    """Internal guard configuration (isolated tests inject storage/pid/exec prefix/hooks path)."""

    storage: StorageConfig = field(default_factory=StorageConfig)
    start_pid: int | None = None
    rw_exec_prefix: tuple[str, ...] | None = None
    agy_hooks_path: Path | None = None
    client_id: str | None = None


_GROK_EVENT_MAP: dict[str, str] = {
    "session_start": "SessionStart",
    "pre_tool_use": "PreToolUse",
    "session_end": "SessionEnd",
    "stop": "Stop",
    "SessionStart": "SessionStart",
    "PreToolUse": "PreToolUse",
    "SessionEnd": "SessionEnd",
    "Stop": "Stop",
}


def _detect_protocol_client(
    payload: Any,
    session: dict[str, Any] | None,
    config: GuardConfig,
) -> str:
    """Detect whether the caller expects AGY (`decision`/`overwrite`) or Claude/Codex/Grok (`hookSpecificOutput`) JSON."""
    if config.client_id in {"claude", "codex", "grok", "agy"}:
        return config.client_id
    if isinstance(payload, dict):
        if "tool_name" in payload or "hook_event_name" in payload:
            if isinstance( session, dict) and session.get("client_id") in {"claude", "codex", "grok"}:
                return str(session["client_id"])
            return "claude"
        if "toolName" in payload or payload.get("hookEventName") in {"pre_tool_use", "session_start"}:
            return "grok"
        if "toolCall" in payload:
            return "agy"
    if isinstance(session, dict):
        sc = session.get("client_id")
        if sc in {"claude", "codex", "grok", "agy"}:
            return str(sc)
    return "agy"


def _parse_hook_event_and_tool(
    payload: Any,
    protocol_client: str,
) -> tuple[str | None, str | None, dict[str, Any] | None, str | None]:
    """Normalize hook payload across AGY, Claude Code (`2.1.332`), Codex CLI, and Grok CLI.

    Returns `(event_name, tool_name, tool_args, error_reason)`.
    """
    if not isinstance(payload, dict):
        return None, None, None, "hook payload must be a JSON object"

    raw_event = payload.get("hook_event_name") or payload.get("hookEventName")
    event_name = _GROK_EVENT_MAP.get(raw_event, raw_event) if isinstance(raw_event, str) else None

    if event_name == "SessionStart":
        return "SessionStart", None, {}, None

    if event_name != "PreToolUse":
        return event_name, None, None, f"unexpected hook event: {raw_event!r}"

    # 1. AGY format: `{"hookEventName": "PreToolUse", "toolCall": {"name": "...", "args": {...}}}`
    if "toolCall" in payload:
        tool_call = payload.get("toolCall")
        if not isinstance(tool_call, dict):
            return "PreToolUse", None, None, "missing toolCall object"
        t_name = tool_call.get("name")
        if not isinstance(t_name, str) or not t_name:
            return "PreToolUse", None, None, "missing toolCall.name"
        t_args = tool_call.get("args")
        if t_args is None:
            t_args = {}
        if not isinstance(t_args, dict):
            return "PreToolUse", None, None, "toolCall.args must be a JSON object"
        return "PreToolUse", t_name, t_args, None

    # 2. Claude Code / Codex / Grok format: `{"hook_event_name": "PreToolUse", "tool_name": "...", "tool_input": {...}}`
    t_name = payload.get("tool_name") if "tool_name" in payload else payload.get("toolName")
    if not isinstance(t_name, str) or not t_name:
        if protocol_client == "agy":
            return "PreToolUse", None, None, "missing toolCall object"
        return "PreToolUse", None, None, "missing tool_name in PreToolUse payload"
    raw_input = payload.get("tool_input") if "tool_input" in payload else payload.get("toolInput")
    if raw_input is None:
        t_args = {}
    elif isinstance(raw_input, dict):
        t_args = raw_input
    elif isinstance(raw_input, str) and t_name == "apply_patch":
        t_args = {"patch": raw_input}
    else:
        return "PreToolUse", t_name, None, "tool_input must be a JSON object"
    return "PreToolUse", t_name, t_args, None


def _format_client_decision(
    decision: dict[str, Any],
    protocol_client: str,
    *,
    original_tool_input: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Format internal guard decision for the target client (`agy` vs `claude`/`codex`/`grok`).

    For Claude Code `2.1.332` (and compatible Codex/Grok `PreToolUse` hooks), emits:
      `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"|"deny", ...}}`
    plus top-level `"decision"` and `"reason"` / `"overwrite"` for backwards-compatible callers.
    """
    if protocol_client == "agy" or "hookSpecificOutput" in decision:
        return decision

    is_allow = decision.get("decision") == "allow"
    overwrite = decision.get("overwrite")
    reason = str(decision.get("reason") or "")

    hook_out: dict[str, Any] = {
        "hookEventName": "PreToolUse",
        "permissionDecision": "allow" if is_allow else "deny",
    }
    if not is_allow and reason:
        hook_out["permissionDecisionReason"] = reason
    if is_allow and isinstance(overwrite, dict) and overwrite:
        merged_input = dict(original_tool_input) if isinstance(original_tool_input, dict) else {}
        merged_input.update(overwrite)
        hook_out["updatedInput"] = merged_input

    out: dict[str, Any] = {
        "decision": "allow" if is_allow else "deny",
        "hookSpecificOutput": hook_out,
    }
    if not is_allow and reason:
        out["reason"] = reason
    if is_allow and isinstance(overwrite, dict) and overwrite:
        out["overwrite"] = overwrite
    return out


def _evaluate_session_start_hook(
    session: dict[str, Any] | None,
    payload: Any,
    protocol_client: str,
) -> dict[str, Any]:
    """Handle `SessionStart` hook payloads for Claude, Codex, and Grok (including continuation brief)."""
    out: dict[str, Any] = {"continue": True, "decision": "allow"}
    brief_path_raw = os.environ.get("AGENT_SESSION_CONTINUATION_BRIEF", "").strip()
    if not brief_path_raw and isinstance(session, dict):
        brief_path_raw = str(session.get("continuation_brief_path") or "").strip()

    additional_lines: list[str] = []
    if isinstance(session, dict):
        smode = str(session.get("session_mode") or "research-workspace")
        sid = str(session.get("session_id") or "")
        additional_lines.append(
            f"[Agent Toolchain Guarded Session] mode={smode} client={protocol_client} session_id={sid}"
        )
        additional_lines.append("Read Drive files through agent-session fetch request --grant-id ID --file-id ID; "
                                "use fetch status --fetch-id ID for the verified inbox path.")
    if brief_path_raw:
        bp = Path(brief_path_raw)
        try:
            st = bp.lstat()
            if (
                not stat.S_ISLNK(st.st_mode)
                and stat.S_ISREG(st.st_mode)
                and st.st_uid == os.getuid()
                and st.st_size <= 65536
            ):
                doc = json.loads(bp.read_text(encoding="utf-8"))
                if isinstance(doc, dict) and doc.get("contract") == "task-continuation-brief/v1":
                    tid = str(doc.get("task_id") or "")
                    cont = doc.get("continuation") if isinstance(doc.get("continuation"), dict) else {}
                    summary = str(cont.get("summary") or cont.get("note") or "")
                    ref_h = cont.get("reference_handoff") if isinstance(cont.get("reference_handoff"), dict) else {}
                    frozen = str(ref_h.get("frozen_commit") or ref_h.get("head") or "")
                    additional_lines.append(
                        f"[Continuation Brief] task_id={tid} frozen_commit={frozen} summary={summary[:200]}"
                    )
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            pass

    if additional_lines:
        out["hookSpecificOutput"] = {
            "hookEventName": "SessionStart",
            "additionalContext": "\n".join(additional_lines),
        }
    return out


def guard_protocol_info(executable_path: Path | None = None) -> dict[str, Any]:
    """Emit structured guard-hook protocol and executable identity for fail-closed preflight."""
    if executable_path is not None:
        exe = executable_path
    else:
        argv0 = Path(sys.argv[0]) if sys.argv and sys.argv[0] else Path(sys.executable)
        exe = argv0 if argv0.exists() else Path(sys.executable)
    return {
        "ok": True,
        "contract": GUARD_HOOK_PROTOCOL,
        "protocol_version": GUARD_HOOK_PROTOCOL_VERSION,
        "tool_version": TOOL_VERSION,
        "executable_realpath": str(exe.resolve(strict=False)),
    }


def compute_agy_hook_fingerprint(hooks_path: Path, hook_exe_realpath: Path) -> str:
    """Compute SHA-256 fingerprint binding both `hooks.json` bytes and guard executable bytes."""
    try:
        hst = hooks_path.lstat()
    except OSError as exc:
        raise ValueError(f"AGY hooks config unavailable: {hooks_path}") from exc
    if stat.S_ISLNK(hst.st_mode) or not stat.S_ISREG(hst.st_mode):
        raise ValueError(f"AGY hooks config must be a regular non-symlink file: {hooks_path}")
    if not is_safe_owner_and_mode(hst, allow_root=False):
        raise ValueError(f"AGY hooks config ownership or permissions unsafe: {hooks_path}")
    if hst.st_size > 1_048_576:
        raise ValueError(f"AGY hooks config exceeds max size: {hooks_path}")
    hooks_bytes = hooks_path.read_bytes()

    try:
        exe_real = hook_exe_realpath.resolve(strict=True)
        est = exe_real.stat()
    except OSError as exc:
        raise ValueError(f"guard hook executable unavailable: {hook_exe_realpath}") from exc
    if not stat.S_ISREG(est.st_mode) or not os.access(exe_real, os.X_OK):
        raise ValueError(f"guard hook executable is not an executable regular file: {exe_real}")
    if not is_safe_owner_and_mode(est, allow_root=True):
        raise ValueError(f"guard hook executable ownership or permissions unsafe: {exe_real}")
    exe_bytes = exe_real.read_bytes()

    h = hashlib.sha256()
    h.update(hooks_bytes)
    h.update(b"\x00")
    h.update(str(exe_real).encode("utf-8"))
    h.update(b"\x00")
    h.update(exe_bytes)
    return h.hexdigest()


def _deny(reason: str) -> dict[str, Any]:
    return {"decision": "deny", "reason": f"research-workspace guard: {reason}"}


def _allow(overwrite: dict[str, Any] | None = None) -> dict[str, Any]:
    if overwrite:
        return {"decision": "allow", "overwrite": overwrite}
    return {"decision": "allow"}


def _resolve_rw_exec_prefix(config: GuardConfig) -> list[str]:
    if config.rw_exec_prefix is not None:
        return list(config.rw_exec_prefix)
    home = Path.home()
    candidates = (
        home / "bin" / "research-workspace",
        home / ".local" / "share" / "uv" / "tools" / "coding-agent-toolchain" / "bin" / "research-workspace",
        home / ".local" / "bin" / "research-workspace",
    )
    for fixed in candidates:
        if fixed.is_file() and os.access(fixed, os.X_OK):
            return [str(fixed)]
    found = shutil.which("research-workspace")
    if found and Path(found).is_file() and os.access(found, os.X_OK):
        return [found]
    return [sys.executable, "-m", "agent_toolchain.research_workspace"]


def _reject_unexpected_path_keys(tool_args: dict[str, Any], allowed_keys: set[str], tool_name: str) -> None:
    unexpected = sorted(
        key
        for key, val in tool_args.items()
        if val is not None and key in _KNOWN_PATH_ARG_KEYS and key not in allowed_keys
    )
    if unexpected:
        raise ValueError(
            f"unexpected path-like argument key(s) for {tool_name!r}: {', '.join(unexpected)}"
        )


def _map_virtual_sandbox_path(
    raw_path: str,
    *,
    work_dir: Path,
    readonly_dir: Path,
    allow_readonly: bool,
) -> tuple[str, bool]:
    """Map in-sandbox virtual paths (`/work/research`, `/work/readonly`) to host paths."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("path argument must be a non-empty string")
    if any(ch in raw_path for ch in ("\x00", "\r", "\n")):
        raise ValueError("path argument contains control characters")
    if not raw_path.startswith("/"):
        return raw_path, False

    lex = os.path.normpath(raw_path)
    if lex == "/work/research":
        return str(work_dir), True
    if lex.startswith("/work/research/"):
        rel = lex.removeprefix("/work/research/")
        return str(work_dir / rel), True
    if lex == "/work/readonly" or lex.startswith("/work/readonly/"):
        if not allow_readonly:
            raise ValueError(f"writing to virtual readonly path is forbidden: {raw_path!r}")
        if lex == "/work/readonly":
            return str(readonly_dir), True
        rel = lex.removeprefix("/work/readonly/")
        return str(readonly_dir / rel), True
    return raw_path, False


def _normalize_target_lexical(raw_path: str, base_dir: Path) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("path argument must be a non-empty string")
    if any(ch in raw_path for ch in ("\x00", "\r", "\n")):
        raise ValueError("path argument contains control characters")
    expanded = os.path.expanduser(raw_path)
    joined = expanded if os.path.isabs(expanded) else os.path.join(str(base_dir), expanded)
    return Path(os.path.normpath(joined))


def _scan_dir_for_symlinks_and_hardlinks(dir_fd: int, expected_dev: int, rel_prefix: str = "") -> None:
    """Recursively verify a directory contains zero symlinks, hardlinks, cross-dev, or specials."""
    for name in sorted(os.listdir(dir_fd)):
        rel = f"{rel_prefix}/{name}" if rel_prefix else name
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"symlink inside directory refused: {rel}")
        if st.st_dev != expected_dev:
            raise ValueError(f"cross-device entry inside directory refused: {rel}")
        if stat.S_ISDIR(st.st_mode):
            sub_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=dir_fd)
            try:
                sub_st = os.fstat(sub_fd)
                if (sub_st.st_dev, sub_st.st_ino) != (st.st_dev, st.st_ino):
                    raise ValueError(f"directory inode changed during scan: {rel}")
                _scan_dir_for_symlinks_and_hardlinks(sub_fd, expected_dev, rel)
            finally:
                os.close(sub_fd)
        elif stat.S_ISREG(st.st_mode):
            if st.st_nlink > 1:
                raise ValueError(f"hardlinked file inside directory refused: {rel}")
        else:
            raise ValueError(f"non-regular entry inside directory refused: {rel}")


def _validate_path_within_roots(
    target: Path,
    allowed_roots: tuple[Path, ...],
    *,
    writable: bool,
    scan_dir_tree: bool,
) -> Path:
    """Verify ``target`` stays strictly inside ``allowed_roots`` with zero symlinks/hardlinks."""
    matched_root: Path | None = None
    for root in allowed_roots:
        if target == root or target.is_relative_to(root):
            matched_root = root
            break
    if matched_root is None:
        raise ValueError(f"path {str(target)!r} is outside allowed Research Workspace roots")

    rel_parts = target.relative_to(matched_root).parts
    if writable:
        if not rel_parts:
            raise ValueError("refusing direct write/delete of workspace root directory itself")
        if any(part in FORBIDDEN_WRITE_DIRS for part in rel_parts):
            raise ValueError(
                f"writing inside workspace customization/repo directory is forbidden: {'/'.join(rel_parts)}"
            )

    root_st = matched_root.lstat()
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise ValueError("allowed root is not a real directory")

    cur = matched_root
    for idx, part in enumerate(rel_parts):
        cur = cur / part
        is_last = idx == len(rel_parts) - 1
        try:
            st = cur.lstat()
        except FileNotFoundError:
            # Missing component: allowed for creating new files (or letting read tool return ENOENT)
            # since every existing ancestor inside matched_root has already been verified symlink-free.
            return target
        except OSError as exc:
            raise ValueError(f"cannot inspect path component {cur}: {exc}") from exc

        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"symlink path component refused: {cur}")
        if st.st_dev != root_st.st_dev:
            raise ValueError(f"cross-device path component refused: {cur}")

        if not is_last:
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"non-directory parent component: {cur}")
            continue

        # Final existing component checks.
        if stat.S_ISREG(st.st_mode):
            if st.st_nlink > 1:
                raise ValueError(f"hardlinked file refused (st_nlink={st.st_nlink}): {cur}")
            return target
        if stat.S_ISDIR(st.st_mode):
            if writable:
                raise ValueError(f"write target cannot be a directory: {cur}")
            if scan_dir_tree:
                dir_fd = os.open(cur, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
                try:
                    fst = os.fstat(dir_fd)
                    if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                        raise ValueError("directory identity changed during verification")
                    _scan_dir_for_symlinks_and_hardlinks(dir_fd, root_st.st_dev)
                finally:
                    os.close(dir_fd)
            return target
        raise ValueError(f"unsupported file type refused: {cur}")

    # Target equals matched_root itself (read/list/grep on workspace root or readonly root).
    if scan_dir_tree:
        dir_fd = os.open(matched_root, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        try:
            _scan_dir_for_symlinks_and_hardlinks(dir_fd, root_st.st_dev)
        finally:
            os.close(dir_fd)
    return target


def _extract_and_validate_read_paths(
    tool_name: str,
    tool_args: dict[str, Any],
    default_cwd: Path | None,
    *,
    base_dir: Path,
    work_dir: Path,
    readonly_dir: Path,
    inbox: Path | None = None,
) -> dict[str, Any]:
    _reject_unexpected_path_keys(tool_args, set(READ_PATH_KEYS), tool_name)
    roots = (work_dir, readonly_dir, inbox) if inbox is not None and inbox.is_dir() else (work_dir, readonly_dir)
    found_any = False
    overwrites: dict[str, Any] = {}
    for key in READ_PATH_KEYS:
        if key not in tool_args or tool_args[key] is None:
            continue
        val = tool_args[key]
        if isinstance(val, str):
            mapped, _was_virtual = _map_virtual_sandbox_path(
                val,
                work_dir=work_dir,
                readonly_dir=readonly_dir,
                allow_readonly=True,
            )
            norm = _normalize_target_lexical(mapped, base_dir)
            _validate_path_within_roots(
                norm,
                roots,
                writable=False,
                scan_dir_tree=True,
            )
            found_any = True
            norm_str = str(norm)
            if val != norm_str:
                overwrites[key] = norm_str
        elif isinstance(val, list) and all(isinstance(item, str) and item.strip() for item in val):
            norm_list: list[str] = []
            changed = False
            for item in val:
                mapped, _was_virtual = _map_virtual_sandbox_path(
                    item,
                    work_dir=work_dir,
                    readonly_dir=readonly_dir,
                    allow_readonly=True,
                )
                norm = _normalize_target_lexical(mapped, base_dir)
                _validate_path_within_roots(
                    norm,
                    roots,
                    writable=False,
                    scan_dir_tree=True,
                )
                norm_str = str(norm)
                norm_list.append(norm_str)
                if item != norm_str:
                    changed = True
            found_any = True
            if changed:
                overwrites[key] = norm_list
        else:
            raise ValueError(f"invalid path argument type for {key!r}")
    if not found_any:
        if tool_name in READ_DIR_TOOLS and default_cwd is not None:
            _validate_path_within_roots(
                default_cwd,
                roots,
                writable=False,
                scan_dir_tree=True,
            )
        else:
            raise ValueError(f"read tool {tool_name!r} missing required path argument")
    return overwrites


def _extract_and_validate_patch_targets(
    tool_args: dict[str, Any],
    *,
    work_dir: Path,
    readonly_dir: Path,
) -> dict[str, Any]:
    _reject_unexpected_path_keys(tool_args, set(WRITE_PATH_KEYS), "apply_patch")
    patch_key: str | None = None
    patch_text: str | None = None
    for key in ("input", "patch", "patchText", "content"):
        val = tool_args.get(key)
        if isinstance(val, str) and val.strip():
            patch_key = key
            patch_text = val
            break
    if patch_text is None:
        for key in WRITE_PATH_KEYS:
            val = tool_args.get(key)
            if isinstance(val, str) and val.strip():
                mapped, _was_virtual = _map_virtual_sandbox_path(
                    val.strip(),
                    work_dir=work_dir,
                    readonly_dir=readonly_dir,
                    allow_readonly=False,
                )
                norm = _normalize_target_lexical(mapped, work_dir)
                _validate_path_within_roots(norm, (work_dir,), writable=True, scan_dir_tree=False)
                norm_str = str(norm)
                return {key: norm_str} if val != norm_str else {}
        raise ValueError("apply_patch payload is missing")

    targets: list[str] = []
    any_changed = False

    def _replace_header(match: re.Match[str]) -> str:
        nonlocal any_changed
        full = match.group(0)
        raw_target = match.group(1).strip()
        mapped, _was_virtual = _map_virtual_sandbox_path(
            raw_target,
            work_dir=work_dir,
            readonly_dir=readonly_dir,
            allow_readonly=False,
        )
        norm = _normalize_target_lexical(mapped, work_dir)
        _validate_path_within_roots(norm, (work_dir,), writable=True, scan_dir_tree=False)
        norm_str = str(norm)
        if norm_str not in targets:
            targets.append(norm_str)
        if raw_target != norm_str:
            any_changed = True
            prefix = full[: match.start(1) - match.start(0)]
            return f"{prefix}{norm_str}"
        return full

    rewritten_patch = _PATCH_TARGET_RE.sub(_replace_header, patch_text)
    if not targets:
        raise ValueError("apply_patch contains no identifiable file targets")
    return {str(patch_key): rewritten_patch} if (any_changed and patch_key) else {}


def _extract_and_validate_write_paths(
    tool_name: str,
    tool_args: dict[str, Any],
    *,
    work_dir: Path,
    readonly_dir: Path,
) -> dict[str, Any]:
    if tool_name == "apply_patch":
        return _extract_and_validate_patch_targets(
            tool_args, work_dir=work_dir, readonly_dir=readonly_dir
        )
    keys = NOTEBOOK_PATH_KEYS if tool_name in NOTEBOOK_WRITE_TOOLS else WRITE_PATH_KEYS
    _reject_unexpected_path_keys(tool_args, set(keys), tool_name)
    present: list[tuple[str, Any]] = [
        (k, tool_args[k]) for k in keys if k in tool_args and tool_args[k] is not None
    ]
    if not present or any(not isinstance(v, str) or not v.strip() for _, v in present):
        raise ValueError(f"write tool {tool_name!r} target path is missing or ambiguous")

    normalized_pairs: list[tuple[str, str, str]] = []
    for key, raw_val in present:
        mapped, _was_virtual = _map_virtual_sandbox_path(
            raw_val,
            work_dir=work_dir,
            readonly_dir=readonly_dir,
            allow_readonly=False,
        )
        norm = _normalize_target_lexical(mapped, work_dir)
        _validate_path_within_roots(norm, (work_dir,), writable=True, scan_dir_tree=False)
        normalized_pairs.append((key, raw_val, str(norm)))

    unique_targets = {norm_str for _, _, norm_str in normalized_pairs}
    if len(unique_targets) != 1:
        raise ValueError(f"write tool {tool_name!r} target path is missing or ambiguous")
    return {key: norm_str for key, raw_val, norm_str in normalized_pairs if raw_val != norm_str}


# Strictly allowlisted read-only inspection commands & flags for Canonical Read-only mode.
# Every admitted command is rewritten via shlex.join into canonical form (zero globs, zero
# shell operators, zero path-qualified executables, zero unknown flags, zero host escapes).
_CANONICAL_GIT_READONLY_SUBCMDS = frozenset(
    {
        "status",
        "diff",
        "log",
        "show",
        "rev-parse",
        "ls-files",
        "ls-tree",
        "cat-file",
        "describe",
        "blame",
        "grep",
        "merge-base",
        "rev-list",
        "for-each-ref",
        "name-rev",
        "version",
    }
)
# Reject shell operators, redirects, pipelines, command substitution, globs, tilde, backslashes, comments.
_CANONICAL_FORBIDDEN_SHELL_CHARS = re.compile(r"[;&|<>\x60$(){}*?\[\]~\\#\n\r\x00]")
_POSITIVE_INT_RE = re.compile(r"^[0-9]{1,6}$")
_SAFE_RG_TYPE_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
_SAFE_RG_GLOB_RE = re.compile(r"^!?[a-zA-Z0-9_.*?{}\[\]-]{1,64}$")

_LS_ALLOWED_FLAGS = frozenset({"-l", "-a", "-la", "-al", "-1", "-h", "-lh", "-d"})
_WC_ALLOWED_FLAGS = frozenset({"-l", "-c", "-w", "-m", "-lc", "-cl", "--lines", "--bytes", "--words", "--chars"})
_CAT_ALLOWED_FLAGS = frozenset({"-n"})
_RG_BOOL_FLAGS = frozenset(
    {
        "-n",
        "-i",
        "-F",
        "-l",
        "-c",
        "-S",
        "-w",
        "-H",
        "-I",
        "--files",
        "--no-heading",
        "--line-number",
        "--fixed-strings",
        "--ignore-case",
        "--files-with-matches",
        "--smart-case",
        "--word-regexp",
        "--count",
        "--color=never",
    }
)
_RG_INT_VALUE_FLAGS = frozenset({"-A", "-B", "-C", "-m", "--max-count", "--max-depth"})
_GREP_BOOL_FLAGS = frozenset({"-n", "-i", "-F", "-E", "-l", "-c", "-w", "-H", "-h", "-o", "-q"})

_GIT_ALLOWED_SUBCMD_FLAGS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    # subcmd -> (exact boolean flags, value-taking flags accepting safe non-path scalars)
    "status": (frozenset({"-s", "--short", "-b", "--branch", "--porcelain", "--porcelain=v1", "--porcelain=v2", "--untracked-files=no", "--untracked-files=normal", "--untracked-files=all"}), frozenset()),
    "diff": (frozenset({"--stat", "--numstat", "--name-only", "--name-status", "--cached", "--staged", "--check", "--summary", "--no-color", "--shortstat", "--raw"}), frozenset({"-U"})),
    "log": (frozenset({"--oneline", "--stat", "--name-only", "--name-status", "--decorate", "--no-decorate", "--no-merges", "--first-parent", "--graph", "--all", "--no-color"}), frozenset({"-n", "--max-count", "--format", "--pretty"})),
    "show": (frozenset({"--stat", "--name-only", "--name-status", "--no-patch", "-s", "--no-color"}), frozenset({"--format", "--pretty"})),
    "rev-parse": (frozenset({"--verify", "--short", "--abbrev-ref", "--show-toplevel", "--git-dir", "--git-common-dir", "--is-inside-work-tree", "--symbolic-full-name"}), frozenset()),
    "ls-files": (frozenset({"--cached", "--others", "--modified", "--deleted", "--stage", "-z"}), frozenset()),
    "ls-tree": (frozenset({"-r", "-d", "-l", "--name-only", "--full-tree"}), frozenset()),
    "cat-file": (frozenset({"-t", "-s", "-p", "-e"}), frozenset()),
    "describe": (frozenset({"--tags", "--always", "--dirty", "--long", "--abbrev=0"}), frozenset()),
    "blame": (frozenset({"--line-porcelain", "-e", "-n", "-s"}), frozenset({"-L"})),
    "grep": (frozenset({"-n", "-i", "-F", "-E", "-l", "-c", "-w", "--line-number", "--name-only", "--count", "--no-color"}), frozenset({"-e"})),
    "merge-base": (frozenset({"--is-ancestor"}), frozenset()),
    "rev-list": (frozenset({"--count", "--first-parent", "--max-parents=0", "--reverse"}), frozenset({"-n", "--max-count"})),
    "for-each-ref": (frozenset(), frozenset({"--format", "--sort"})),
    "name-rev": (frozenset({"--name-only", "--tags"}), frozenset()),
    "version": (frozenset(), frozenset()),
}


def _scan_canonical_dir_safe(
    dir_path: Path,
    *,
    allowed_roots: tuple[Path, ...],
    forbidden_roots: tuple[Path, ...],
    max_entries: int = 20_000,
) -> None:
    """Verify a directory inside Canonical Read-only roots contains no escaping symlinks or hardlinks."""
    visited = [0]

    def _walk(cur_fd: int, cur_host: Path, root_dev: int) -> None:
        for name in sorted(os.listdir(cur_fd)):
            if name == ".git":
                continue
            visited[0] += 1
            if visited[0] > max_entries:
                return
            child_host = cur_host / name
            st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                resolved = child_host.resolve(strict=False)
                if not any(resolved == r or resolved.is_relative_to(r) for r in allowed_roots):
                    raise ValueError(f"escaping symlink inside directory refused: {child_host}")
                if is_protected_or_sensitive_path(resolved, extra_forbidden_roots=forbidden_roots):
                    raise ValueError(f"symlink to protected/sensitive path refused: {child_host}")
                continue
            if st.st_dev != root_dev:
                raise ValueError(f"cross-device entry inside directory refused: {child_host}")
            if stat.S_ISREG(st.st_mode):
                if st.st_nlink > 1:
                    raise ValueError(f"hardlinked file inside directory refused: {child_host}")
                if is_protected_or_sensitive_path(child_host, extra_forbidden_roots=forbidden_roots):
                    raise ValueError(f"protected/sensitive file inside scanned directory refused: {child_host}")
            elif stat.S_ISDIR(st.st_mode):
                if is_protected_or_sensitive_path(child_host, extra_forbidden_roots=forbidden_roots):
                    raise ValueError(f"protected/sensitive directory inside scanned directory refused: {child_host}")
                sub_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
                try:
                    sub_st = os.fstat(sub_fd)
                    if (sub_st.st_dev, sub_st.st_ino) != (st.st_dev, st.st_ino):
                        raise ValueError(f"directory inode changed during scan: {child_host}")
                    _walk(sub_fd, child_host, root_dev)
                finally:
                    os.close(sub_fd)

    root_fd = os.open(dir_path, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        root_dev = os.fstat(root_fd).st_dev
        _walk(root_fd, dir_path, root_dev)
    finally:
        os.close(root_fd)


def _validate_canonical_read_path(
    raw_path: str,
    *,
    base_dir: Path,
    allowed_roots: tuple[Path, ...],
    forbidden_roots: tuple[Path, ...],
    require_regular_file: bool = False,
    scan_dir: bool = False,
) -> Path:
    norm = _normalize_target_lexical(raw_path, base_dir)
    if not any(norm == root or norm.is_relative_to(root) for root in allowed_roots):
        raise ValueError(f"path {str(norm)!r} is outside allowed Canonical Read-only roots")
    resolved = norm.resolve(strict=False)
    if not any(resolved == root or resolved.is_relative_to(root) for root in allowed_roots):
        raise ValueError(f"symlink escape outside Canonical Read-only roots refused: {raw_path!r}")
    if is_protected_or_sensitive_path(resolved, extra_forbidden_roots=forbidden_roots):
        raise ValueError(f"protected/sensitive path refused in Canonical Read-only mode: {raw_path!r}")

    try:
        lst = norm.lstat()
    except FileNotFoundError:
        if require_regular_file:
            raise ValueError(f"target file does not exist: {raw_path!r}") from None
        return resolved
    except OSError as exc:
        raise ValueError(f"cannot inspect path {raw_path!r}: {exc}") from exc

    if stat.S_ISLNK(lst.st_mode):
        # Symlink already verified to resolve inside allowed_roots & non-sensitive; check final target.
        try:
            tst = resolved.lstat()
        except OSError as exc:
            raise ValueError(f"dangling or unreadable symlink refused: {raw_path!r}") from exc
        if stat.S_ISREG(tst.st_mode) and tst.st_nlink > 1:
            raise ValueError(f"hardlinked target refused: {raw_path!r}")
        if require_regular_file and not stat.S_ISREG(tst.st_mode):
            raise ValueError(f"target is not a regular file: {raw_path!r}")
        if scan_dir and stat.S_ISDIR(tst.st_mode):
            _scan_canonical_dir_safe(resolved, allowed_roots=allowed_roots, forbidden_roots=forbidden_roots)
        return resolved

    if stat.S_ISREG(lst.st_mode):
        if lst.st_nlink > 1:
            raise ValueError(f"hardlinked file refused (st_nlink={lst.st_nlink}): {raw_path!r}")
        return resolved
    if stat.S_ISDIR(lst.st_mode):
        if require_regular_file:
            raise ValueError(f"directory cannot be used where regular file is required: {raw_path!r}")
        if scan_dir:
            _scan_canonical_dir_safe(resolved, allowed_roots=allowed_roots, forbidden_roots=forbidden_roots)
        return resolved
    raise ValueError(f"unsupported file type refused: {raw_path!r}")


def _validate_outbox_safe_for_canonical(outbox_path: Path, canonical_root: Path, forbidden_roots: tuple[Path, ...]) -> Path:
    """Defense-in-depth validation ensuring outbox_dir is strictly outside repos, $HOME, and sensitive trees."""
    try:
        _assert_no_symlink_components(outbox_path)
    except WorkspaceError as exc:
        raise ValueError(exc.reason) from exc
    ost = outbox_path.lstat()
    if stat.S_ISLNK(ost.st_mode) or not stat.S_ISDIR(ost.st_mode) or ost.st_uid != os.getuid():
        raise ValueError("canonical-readonly outbox_dir must be a real UID-owned directory")
    resolved_outbox = outbox_path.resolve(strict=True)
    if (
        resolved_outbox == canonical_root
        or resolved_outbox.is_relative_to(canonical_root)
        or canonical_root.is_relative_to(resolved_outbox)
    ):
        raise ValueError("outbox_dir overlaps canonical_root")
    if _is_unbounded_home_scope(resolved_outbox):
        raise ValueError("outbox_dir cannot be $HOME or an ancestor")
    if _has_git_checkout_marker(resolved_outbox):
        raise ValueError("outbox_dir cannot reside inside any Git checkout")
    if is_protected_or_sensitive_path(resolved_outbox, extra_forbidden_roots=forbidden_roots):
        raise ValueError("outbox_dir cannot reside inside a protected/sensitive host path")
    verify_workspace_no_customization_dirs(resolved_outbox, resolved_outbox)
    return resolved_outbox


_CANONICAL_RESEARCH_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CANONICAL_RESEARCH_JOB_IDEM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_CANONICAL_RESEARCH_JOB_B64_RE = re.compile(r"^[A-Za-z0-9+/=]{4,65536}$")
_CANONICAL_RESEARCH_JOB_STATE_RE = re.compile(r"^[A-Z0-9_]{1,40}$")
_CANONICAL_RESEARCH_JOB_POSINT_RE = re.compile(r"^[1-9][0-9]{0,3}$")
_CANONICAL_RESEARCH_JOB_REASON_RE = re.compile(r"^[A-Za-z0-9._:/ -]{1,120}$")
_CANONICAL_RESEARCH_JOB_ACTIONS: dict[str, dict[str, Any]] = {
    "submit": {
        "value_flags": {
            "--request-file": "request_file",
            "--request-b64": "b64",
            "--policy-id": "id",
            "--task-id": "id",
            "--idempotency-key": "idem",
            "--max-segments": "posint",
        },
        "bool_flags": frozenset({"--run", "--json", "--wait", "--no-deliver"}),
        "required_flags": frozenset(),
        "xor_flags": ("--request-file", "--request-b64"),
    },
    "status": {
        "value_flags": {"--job-id": "id"},
        "bool_flags": frozenset({"--json", "--verbose"}),
        "required_flags": frozenset({"--job-id"}),
        "xor_flags": None,
    },
    "run": {
        "value_flags": {"--job-id": "id", "--max-segments": "posint"},
        "bool_flags": frozenset({"--json", "--wait", "--no-deliver"}),
        "required_flags": frozenset({"--job-id"}),
        "xor_flags": None,
    },
    "recover": {
        "value_flags": {"--job-id": "id", "--max-segments": "posint"},
        "bool_flags": frozenset({"--json", "--resume", "--deliver"}),
        "required_flags": frozenset({"--job-id"}),
        "xor_flags": None,
    },
    "cancel": {
        "value_flags": {"--job-id": "id", "--reason": "reason"},
        "bool_flags": frozenset({"--json"}),
        "required_flags": frozenset({"--job-id"}),
        "xor_flags": None,
    },
    "result": {
        "value_flags": {"--job-id": "id"},
        "bool_flags": frozenset({"--json"}),
        "required_flags": frozenset({"--job-id"}),
        "xor_flags": None,
    },
    "list": {
        "value_flags": {
            "--task-id": "id",
            "--policy-id": "id",
            "--state": "state",
            "--limit": "posint",
        },
        "bool_flags": frozenset({"--json"}),
        "required_flags": frozenset(),
        "xor_flags": None,
    },
}


def _validate_canonical_research_job(
    args: list[str],
    *,
    base_dir: Path,
    allowed_roots: tuple[Path, ...],
    forbidden_roots: tuple[Path, ...],
) -> tuple[bool, str, str | None]:
    if len(args) < 2 or args[0] != "job":
        return False, "only `research-workspace job <action>` is permitted in Canonical Read-only mode", None
    action = args[1]
    spec = _CANONICAL_RESEARCH_JOB_ACTIONS.get(action)
    if spec is None:
        return False, f"disallowed research-workspace job action {action!r}", None
    home = Path.home().resolve(strict=False)
    allowed_link_dirs = ((home / "bin").resolve(strict=False), (home / ".local" / "bin").resolve(strict=False))
    allowed_target_dirs = (
        *allowed_link_dirs,
        (home / ".local" / "share" / "uv" / "tools").resolve(strict=False),
    )
    cand: Path | None = None
    for fixed in (home / "bin" / "research-workspace", home / ".local" / "bin" / "research-workspace"):
        if fixed.exists() or fixed.is_symlink():
            cand = fixed
            break
    if cand is None:
        located = shutil.which("research-workspace")
        if not located:
            return False, "research-workspace binary not found in trusted user bin directories", None
        cand = Path(located)
    try:
        lex_parent = cand.parent.resolve(strict=True)
        resolved_exe = cand.resolve(strict=True)
        est = resolved_exe.stat()
    except OSError:
        return False, "research-workspace binary unavailable", None
    if not any(lex_parent == d or lex_parent.is_relative_to(d) for d in allowed_link_dirs):
        return False, "research-workspace executable is outside trusted user bin directories", None
    if not any(resolved_exe == d or resolved_exe.is_relative_to(d) for d in allowed_target_dirs):
        return False, "research-workspace target resolves outside trusted directories", None
    if not stat.S_ISREG(est.st_mode) or not os.access(resolved_exe, os.X_OK) or not is_safe_owner_and_mode(est, allow_root=True):
        return False, "research-workspace binary permissions or ownership unsafe", None

    value_flags: dict[str, str] = spec["value_flags"]
    bool_flags: frozenset[str] = spec["bool_flags"]
    seen: set[str] = set()
    clean_args: list[str] = ["job", action]
    i = 2
    while i < len(args):
        tok = args[i]
        if tok == "--" or not tok.startswith("--"):
            return False, f"positional or passthrough argument {tok!r} forbidden in research-workspace job", None
        if "=" in tok:
            flag, val = tok.split("=", 1)
            step = 1
        elif tok in bool_flags:
            if tok in seen:
                return False, f"duplicate flag {tok!r}", None
            seen.add(tok)
            clean_args.append(tok)
            i += 1
            continue
        elif tok in value_flags:
            if i + 1 >= len(args):
                return False, f"missing value for {tok!r}", None
            flag, val = tok, args[i + 1]
            step = 2
        else:
            return False, f"disallowed research-workspace job flag {tok!r}", None

        if flag not in value_flags or flag in seen:
            return False, f"disallowed or duplicate flag {flag!r}", None
        kind = value_flags[flag]
        if kind == "request_file":
            rp = _normalize_target_lexical(val, base_dir)
            if rp.suffix != ".json":
                return False, f"unsafe --request-file {val!r}", None
            try:
                _assert_no_symlink_components(rp)
                rres = _validate_canonical_read_path(
                    str(rp),
                    base_dir=base_dir,
                    allowed_roots=allowed_roots,
                    forbidden_roots=(
                        *forbidden_roots,
                        home / ".local" / "state" / "agent-toolchain",
                    ),
                    require_regular_file=True,
                )
            except (ValueError, WorkspaceError) as exc:
                reason = exc.reason if isinstance(exc, WorkspaceError) else str(exc)
                return False, f"disallowed --request-file refused: {reason}", None
            if rres.suffix != ".json":
                return False, f"unsafe --request-file {val!r}", None
            val = str(rres)
        elif kind == "b64":
            if not _CANONICAL_RESEARCH_JOB_B64_RE.fullmatch(val):
                return False, "invalid --request-b64 value", None
        elif kind == "id":
            if not _CANONICAL_RESEARCH_JOB_ID_RE.fullmatch(val):
                return False, f"invalid identifier for {flag!r}", None
        elif kind == "idem":
            if not _CANONICAL_RESEARCH_JOB_IDEM_RE.fullmatch(val):
                return False, f"invalid idempotency key for {flag!r}", None
        elif kind == "state":
            if not _CANONICAL_RESEARCH_JOB_STATE_RE.fullmatch(val):
                return False, f"invalid state filter {val!r}", None
        elif kind == "posint":
            if not _CANONICAL_RESEARCH_JOB_POSINT_RE.fullmatch(val):
                return False, f"invalid positive integer for {flag!r}", None
        elif kind == "reason" and not _CANONICAL_RESEARCH_JOB_REASON_RE.fullmatch(val):
            return False, "invalid --reason text", None
        seen.add(flag)
        clean_args.extend([flag, val])
        i += step

    if not spec["required_flags"].issubset(seen):
        return False, f"missing required flags for research-workspace job {action}", None
    xor_flags = spec["xor_flags"]
    if xor_flags is not None and sum(1 for f in xor_flags if f in seen) != 1:
        return False, "submit requires exactly one of --request-file or --request-b64", None
    return True, "", shlex.join([str(resolved_exe), *clean_args])


_CANONICAL_AGENT_SESSION_DELIVER_ACTIONS: dict[str, dict[str, Any]] = {
    "request": {
        "value_flags": {
            "--source": "outbox_file",
            "--source-file": "outbox_file",
            "--request-file": "request_file",
            "--drive-grant-id": "id",
            "--subpath": "utf8_subpath",
            "--target-name": "utf8_name",
            "--task-id": "id",
            "--idempotency-key": "idem",
            "--delivery-id": "id",
            "--note": "reason",
        },
        "bool_flags": frozenset({"--dry-run", "--execute", "--wait", "--json"}),
        "required_flags": frozenset(),
        "xor_flags": ("--source", "--source-file", "--request-file"),
    },
    "status": {
        "value_flags": {"--delivery-id": "id"},
        "bool_flags": frozenset({"--verbose", "--json"}),
        "required_flags": frozenset({"--delivery-id"}),
        "xor_flags": None,
    },
    "recover": {
        "value_flags": {"--delivery-id": "id"},
        "bool_flags": frozenset({"--execute", "--json"}),
        "required_flags": frozenset({"--delivery-id"}),
        "xor_flags": None,
    },
    "list": {
        "value_flags": {
            "--task-id": "id",
            "--drive-grant-id": "id",
            "--state": "state",
            "--limit": "posint",
        },
        "bool_flags": frozenset({"--json"}),
        "required_flags": frozenset(),
        "xor_flags": None,
    },
}


def _resolve_trusted_user_bin(prog: str) -> tuple[bool, str, Path | None]:
    home = Path.home().resolve(strict=False)
    allowed_link_dirs = ((home / "bin").resolve(strict=False), (home / ".local" / "bin").resolve(strict=False))
    allowed_target_dirs = (
        *allowed_link_dirs,
        (home / ".local" / "share" / "uv" / "tools").resolve(strict=False),
    )
    cand: Path | None = None
    for fixed in (home / "bin" / prog, home / ".local" / "bin" / prog):
        if fixed.exists() or fixed.is_symlink():
            cand = fixed
            break
    if cand is None:
        located = shutil.which(prog)
        if not located:
            return False, f"{prog} binary not found in trusted user bin directories", None
        cand = Path(located)
    try:
        lex_parent = cand.parent.resolve(strict=True)
        resolved_exe = cand.resolve(strict=True)
        est = resolved_exe.stat()
    except OSError:
        return False, f"{prog} binary unavailable", None
    if not any(lex_parent == d or lex_parent.is_relative_to(d) for d in allowed_link_dirs):
        return False, f"{prog} executable is outside trusted user bin directories", None
    if not any(resolved_exe == d or resolved_exe.is_relative_to(d) for d in allowed_target_dirs):
        return False, f"{prog} target resolves outside trusted directories", None
    if not stat.S_ISREG(est.st_mode) or not os.access(resolved_exe, os.X_OK) or not is_safe_owner_and_mode(est, allow_root=True):
        return False, f"{prog} binary permissions or ownership unsafe", None
    # Return the validated trusted user-bin entrypoint (e.g. ~/.local/bin/<prog> or ~/bin/<prog>)
    # rather than its internal uv-tools symlink target so downstream Controller hooks validating
    # `allowed_link_dirs` agree 100% without hook-chain contradiction.
    return True, "", lex_parent / cand.name


def _validate_canonical_agent_session(
    args: list[str],
    *,
    canonical_root: Path,
    base_dir: Path,
    allowed_roots: tuple[Path, ...],
    forbidden_roots: tuple[Path, ...],
) -> tuple[bool, str, str | None]:
    """Allow strictly structured `agent-session deliver {request,status,recover,list}`, `grant list`, & `readiness` in CRS."""
    if not args:
        return False, "only `agent-session fetch {request,status,list}`, `deliver {request,status,recover,list}`, `grant list`, or `readiness` is permitted in Canonical Read-only mode", None
    verb = args[0]
    if verb == "readiness":
        action: str | None = None
        spec: dict[str, Any] = {
            "value_flags": {
                "--client": "id",
                "--mode": "id",
                "--drive-grant-id": "id",
            },
            "bool_flags": frozenset({
                "--json",
                "--needs-compute",
                "--needs-repo-read",
                "--needs-repo-write",
                "--needs-report-output",
                "--needs-public-data",
                "--delivery-required",
                "--require-coordination-ready",
            }),
            "required_flags": frozenset(),
            "xor_flags": None,
        }
        flag_start_idx = 1
    elif len(args) < 2:
        return False, "only `agent-session fetch {request,status,list}`, `deliver {request,status,recover,list}`, `grant list`, or `readiness` is permitted in Canonical Read-only mode", None
    elif verb == "grant":
        action = args[1]
        if action != "list":
            return False, f"disallowed agent-session grant action {action!r} in Canonical Read-only mode", None
        spec = {
            "value_flags": {},
            "bool_flags": frozenset({"--json"}),
            "required_flags": frozenset(),
            "xor_flags": None,
        }
        flag_start_idx = 2
    elif verb == "fetch":
        action = args[1]
        flags = {"request": {"--grant-id": "id", "--file-id": "drive_id", "--name": "utf8_name"},
                 "status": {"--fetch-id": "id"}, "list": {}}.get(action)
        if flags is None:
            return False, f"disallowed agent-session fetch action {action!r}", None
        spec = {"value_flags": flags, "bool_flags": {"--json"}, "required_flags": set(flags) - {"--name"},
                "xor_flags": None}
        flag_start_idx = 2
    elif verb == "deliver":
        action = args[1]
        found_spec = _CANONICAL_AGENT_SESSION_DELIVER_ACTIONS.get(action)
        if found_spec is None:
            return False, f"disallowed agent-session deliver action {action!r} in Canonical Read-only mode", None
        spec = found_spec
        flag_start_idx = 2
    else:
        return False, f"disallowed agent-session verb {verb!r} in Canonical Read-only mode", None

    ok_bin, bin_err, resolved_exe = _resolve_trusted_user_bin("agent-session")
    if not ok_bin or resolved_exe is None:
        return False, bin_err, None

    home = Path.home().resolve(strict=False)
    outbox_only_roots = tuple(r for r in allowed_roots if r != canonical_root and not r.is_relative_to(canonical_root)
                              and not r.is_relative_to(drive_fetch.default_inbox_root()))
    value_flags: dict[str, str] = spec["value_flags"]
    bool_flags: frozenset[str] = spec["bool_flags"]
    seen: set[str] = set()
    clean_args: list[str] = [verb, action] if action is not None else [verb]
    i = flag_start_idx
    while i < len(args):
        tok = args[i]
        if tok == "--" or not tok.startswith("--"):
            return False, f"positional or passthrough argument {tok!r} forbidden in agent-session", None
        if "=" in tok:
            flag, val = tok.split("=", 1)
            step = 1
        elif tok in bool_flags:
            if tok in seen:
                return False, f"duplicate flag {tok!r}", None
            seen.add(tok)
            clean_args.append(tok)
            i += 1
            continue
        elif tok in value_flags:
            if i + 1 >= len(args):
                return False, f"missing value for {tok!r}", None
            flag, val = tok, args[i + 1]
            step = 2
        else:
            return False, f"disallowed agent-session flag {tok!r}", None

        if flag not in value_flags or flag in seen:
            return False, f"disallowed or duplicate flag {flag!r}", None
        kind = value_flags[flag]
        if kind in {"outbox_file", "request_file"}:
            if not outbox_only_roots:
                return False, "deliver request requires an admitted outbox_dir in Canonical Read-only mode", None
            rp = _normalize_target_lexical(val, outbox_only_roots[0] if not os.path.isabs(val) else base_dir)
            if kind == "request_file" and rp.suffix != ".json":
                return False, f"unsafe --request-file {val!r}", None
            try:
                _assert_no_symlink_components(rp)
                rres = _validate_canonical_read_path(
                    str(rp),
                    base_dir=outbox_only_roots[0],
                    allowed_roots=outbox_only_roots,
                    forbidden_roots=(
                        *forbidden_roots,
                        home / ".local" / "state" / "agent-toolchain",
                    ),
                    require_regular_file=True,
                )
            except (ValueError, WorkspaceError) as exc:
                reason = exc.reason if isinstance(exc, WorkspaceError) else str(exc)
                return False, f"disallowed {flag} refused: {reason}", None
            val = str(rres)
        elif kind == "utf8_subpath":
            if (
                not val
                or len(val.encode("utf-8")) > 256
                or val.startswith("/")
                or any(ord(c) < 32 or ord(c) == 127 for c in val)
                or any(seg in {".", "..", ".git"} or seg.startswith("-") for seg in val.strip("/").split("/"))
            ):
                return False, f"invalid --subpath {val!r}", None
        elif kind == "drive_id":
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,128}", val):
                return False, "invalid Drive file ID", None
        elif kind == "utf8_name":
            if (
                not val
                or "/" in val
                or "\\" in val
                or val in {".", "..", ".git"}
                or val.startswith("-")
                or len(val.encode("utf-8")) > 255
                or any(ord(c) < 32 or ord(c) == 127 for c in val)
            ):
                return False, f"invalid --target-name {val!r}", None
        elif kind == "id":
            if not _CANONICAL_RESEARCH_JOB_ID_RE.fullmatch(val):
                return False, f"invalid identifier for {flag!r}", None
        elif kind == "idem":
            if not _CANONICAL_RESEARCH_JOB_IDEM_RE.fullmatch(val):
                return False, f"invalid idempotency key for {flag!r}", None
        elif kind == "state":
            if not _CANONICAL_RESEARCH_JOB_STATE_RE.fullmatch(val):
                return False, f"invalid state filter {val!r}", None
        elif kind == "posint":
            if not _CANONICAL_RESEARCH_JOB_POSINT_RE.fullmatch(val):
                return False, f"invalid positive integer for {flag!r}", None
        elif kind == "reason" and (not val or len(val) > 256 or any(ord(c) < 32 or ord(c) == 127 for c in val)):
            return False, "invalid --note text", None
        seen.add(flag)
        if kind == "drive_id":
            clean_args.append(f"{flag}={val}")
        else:
            clean_args.extend([flag, val])
        i += step

    if not spec["required_flags"].issubset(seen):
        return False, f"missing required flags for agent-session {verb} {action}", None
    xor_flags = spec["xor_flags"]
    if xor_flags is not None and sum(1 for f in xor_flags if f in seen) != 1:
        return False, f"agent-session {verb} {action} requires exactly one of {', '.join(xor_flags)}", None
    return True, "", shlex.join([str(resolved_exe), *clean_args])


def _validate_and_rewrite_canonical_command(
    cmd: str,
    *,
    canonical_root: Path,
    base_dir: Path,
    allowed_roots: tuple[Path, ...],
    forbidden_roots: tuple[Path, ...],
    repo_subpath: str = "",
    effective_read_root: Path | None = None,
) -> tuple[bool, str, str | None]:
    """Strictly validate one Canonical Read-only command using allowlist-only flag parsing.

    Returns ``(ok, error_reason, canonical_rewritten_command)``.
    """
    eff_repo_root = effective_read_root if effective_read_root is not None else canonical_root
    if not cmd or not cmd.strip() or _CANONICAL_FORBIDDEN_SHELL_CHARS.search(cmd):
        return (
            False,
            "shell operators, redirects, pipelines, globs, tilde, backslashes, and substitutions are forbidden in Canonical Read-only mode",
            None,
        )
    try:
        tokens = shlex.split(cmd)
    except ValueError as exc:
        return False, f"invalid shell syntax: {exc}", None
    if not tokens:
        return False, "empty command", None

    raw_prog = tokens[0]
    if "/" in raw_prog or "\\" in raw_prog or raw_prog in {".", ".."}:
        return False, f"path-qualified executable {raw_prog!r} is forbidden in Canonical Read-only mode", None
    args = tokens[1:]

    try:
        if raw_prog == "research-workspace":
            return _validate_canonical_research_job(
                args,
                base_dir=base_dir,
                allowed_roots=allowed_roots,
                forbidden_roots=forbidden_roots,
            )

        if raw_prog == "agent-session":
            return _validate_canonical_agent_session(
                args,
                canonical_root=canonical_root,
                base_dir=base_dir,
                allowed_roots=allowed_roots,
                forbidden_roots=forbidden_roots,
            )

        if raw_prog in {"pwd", "true", "false"}:
            if args:
                return False, f"{raw_prog!r} accepts no arguments in Canonical Read-only mode", None
            return True, "", shlex.join([raw_prog])

        if raw_prog == "ls":
            flags: list[str] = []
            paths: list[str] = []
            after_dd = False
            for a in args:
                if not after_dd and a == "--":
                    after_dd = True
                    continue
                if not after_dd and a.startswith("-"):
                    if a not in _LS_ALLOWED_FLAGS:
                        return False, f"disallowed ls flag {a!r}", None
                    flags.append(a)
                else:
                    p = _validate_canonical_read_path(
                        a, base_dir=base_dir, allowed_roots=allowed_roots, forbidden_roots=forbidden_roots, scan_dir=True
                    )
                    paths.append(str(p))
            if not paths:
                p = _validate_canonical_read_path(
                    str(base_dir), base_dir=base_dir, allowed_roots=allowed_roots, forbidden_roots=forbidden_roots, scan_dir=True
                )
                paths.append(str(p))
            return True, "", shlex.join(["ls", *flags, "--", *paths])

        if raw_prog == "stat":
            paths = []
            after_dd = False
            for a in args:
                if not after_dd and a == "--":
                    after_dd = True
                    continue
                if not after_dd and a.startswith("-"):
                    return False, f"disallowed stat flag {a!r}", None
                p = _validate_canonical_read_path(
                    a, base_dir=base_dir, allowed_roots=allowed_roots, forbidden_roots=forbidden_roots
                )
                paths.append(str(p))
            if not paths:
                return False, "stat requires at least one path inside allowed roots", None
            return True, "", shlex.join(["stat", "--", *paths])

        if raw_prog in {"wc", "cat", "sha256sum", "md5sum"}:
            allowed_f = {
                "wc": _WC_ALLOWED_FLAGS,
                "cat": _CAT_ALLOWED_FLAGS,
                "sha256sum": frozenset(),
                "md5sum": frozenset(),
            }[raw_prog]
            flags = []
            paths = []
            after_dd = False
            for a in args:
                if not after_dd and a == "--":
                    after_dd = True
                    continue
                if not after_dd and a.startswith("-"):
                    if a not in allowed_f:
                        return False, f"disallowed {raw_prog} flag {a!r}", None
                    flags.append(a)
                else:
                    p = _validate_canonical_read_path(
                        a,
                        base_dir=base_dir,
                        allowed_roots=allowed_roots,
                        forbidden_roots=forbidden_roots,
                        require_regular_file=True,
                    )
                    paths.append(str(p))
            if not paths:
                return False, f"{raw_prog} requires at least one regular file inside allowed roots", None
            return True, "", shlex.join([raw_prog, *flags, "--", *paths])

        if raw_prog in {"head", "tail"}:
            flags = []
            paths = []
            i = 0
            after_dd = False
            while i < len(args):
                a = args[i]
                if not after_dd and a == "--":
                    after_dd = True
                    i += 1
                    continue
                if not after_dd and a == "-n":
                    if i + 1 >= len(args) or not _POSITIVE_INT_RE.fullmatch(args[i + 1]):
                        return False, f"{raw_prog} -n requires a positive integer", None
                    flags.extend(["-n", args[i + 1]])
                    i += 2
                    continue
                if not after_dd and a.startswith("-"):
                    return False, f"disallowed {raw_prog} flag {a!r}", None
                p = _validate_canonical_read_path(
                    a,
                    base_dir=base_dir,
                    allowed_roots=allowed_roots,
                    forbidden_roots=forbidden_roots,
                    require_regular_file=True,
                )
                paths.append(str(p))
                i += 1
            if not paths:
                return False, f"{raw_prog} requires at least one regular file inside allowed roots", None
            return True, "", shlex.join([raw_prog, *flags, "--", *paths])

        if raw_prog == "grep":
            flags = []
            positional: list[str] = []
            after_dd = False
            for a in args:
                if not after_dd and a == "--":
                    after_dd = True
                    continue
                if not after_dd and a.startswith("-"):
                    if a not in _GREP_BOOL_FLAGS:
                        return False, f"disallowed grep flag {a!r}", None
                    flags.append(a)
                else:
                    positional.append(a)
            if len(positional) < 2:
                return False, "grep requires a pattern and at least one explicit file inside allowed roots", None
            pattern = positional[0]
            validated_files = [
                str(
                    _validate_canonical_read_path(
                        fp,
                        base_dir=base_dir,
                        allowed_roots=allowed_roots,
                        forbidden_roots=forbidden_roots,
                        require_regular_file=True,
                    )
                )
                for fp in positional[1:]
            ]
            return True, "", shlex.join(["grep", *flags, "-e", pattern, "--", *validated_files])

        if raw_prog == "rg":
            flags = []
            positional = []
            files_mode = False
            after_dd = False
            i = 0
            while i < len(args):
                a = args[i]
                if not after_dd and a == "--":
                    after_dd = True
                    i += 1
                    continue
                if not after_dd and a.startswith("-"):
                    if a in _RG_BOOL_FLAGS:
                        if a == "--files":
                            files_mode = True
                        flags.append(a)
                        i += 1
                        continue
                    if a in _RG_INT_VALUE_FLAGS:
                        if i + 1 >= len(args) or not _POSITIVE_INT_RE.fullmatch(args[i + 1]):
                            return False, f"rg {a} requires a positive integer", None
                        flags.extend([a, args[i + 1]])
                        i += 2
                        continue
                    if a in {"-t", "--type"}:
                        if i + 1 >= len(args) or not _SAFE_RG_TYPE_RE.fullmatch(args[i + 1]):
                            return False, "invalid rg --type value", None
                        flags.extend([a, args[i + 1]])
                        i += 2
                        continue
                    if a in {"-g", "--glob"}:
                        if i + 1 >= len(args) or "/" in args[i + 1] or not _SAFE_RG_GLOB_RE.fullmatch(args[i + 1]):
                            return False, f"disallowed rg --glob value: {args[i + 1] if i + 1 < len(args) else ''!r}", None
                        flags.extend([a, args[i + 1]])
                        i += 2
                        continue
                    return False, f"disallowed rg flag {a!r} (only explicit safe read-only flags permitted)", None
                positional.append(a)
                i += 1

            if files_mode:
                raw_targets = positional if positional else [str(base_dir)]
                validated_targets = [
                    str(
                        _validate_canonical_read_path(
                            tp, base_dir=base_dir, allowed_roots=allowed_roots, forbidden_roots=forbidden_roots, scan_dir=True
                        )
                    )
                    for tp in raw_targets
                ]
                return True, "", shlex.join(["rg", "--no-config", *flags, "--", *validated_targets])

            if not positional:
                return False, "rg requires a search pattern", None
            pattern = positional[0]
            raw_targets = positional[1:] if len(positional) > 1 else [str(base_dir)]
            validated_targets = [
                str(
                    _validate_canonical_read_path(
                        tp, base_dir=base_dir, allowed_roots=allowed_roots, forbidden_roots=forbidden_roots, scan_dir=True
                    )
                )
                for tp in raw_targets
            ]
            return True, "", shlex.join(["rg", "--no-config", *flags, "-e", pattern, "--", *validated_targets])

        if raw_prog == "git":
            i = 0
            git_dir_target = canonical_root
            subcmd: str | None = None
            sub_args: list[str] = []
            while i < len(args):
                a = args[i]
                if a == "-C":
                    if i + 1 >= len(args):
                        return False, "missing git -C argument", None
                    cand_c = _normalize_target_lexical(args[i + 1], base_dir)
                    if repo_subpath and cand_c != canonical_root and not (
                        cand_c == eff_repo_root or cand_c.is_relative_to(eff_repo_root)
                    ):
                        return False, f"git -C target outside authorized repo_subpath {repo_subpath!r} refused", None
                    allowed_git_c_roots = (canonical_root,) if not repo_subpath else (canonical_root, eff_repo_root)
                    git_dir_target = _validate_canonical_read_path(
                        str(cand_c),
                        base_dir=base_dir,
                        allowed_roots=allowed_git_c_roots,
                        forbidden_roots=forbidden_roots,
                    )
                    if repo_subpath and git_dir_target != canonical_root and not (
                        git_dir_target == eff_repo_root or git_dir_target.is_relative_to(eff_repo_root)
                    ):
                        return False, f"git -C target outside authorized repo_subpath {repo_subpath!r} refused", None
                    if not git_dir_target.is_dir():
                        return False, "git -C target must be a directory inside canonical_root", None
                    i += 2
                    continue
                if a in ("--no-pager", "--no-optional-locks"):
                    i += 1
                    continue
                if a.startswith("-"):
                    return False, f"disallowed git global flag {a!r} in Canonical Read-only mode", None
                subcmd = a
                sub_args = args[i + 1 :]
                break
            if subcmd not in _CANONICAL_GIT_READONLY_SUBCMDS:
                return False, f"git subcommand {subcmd!r} is forbidden in Canonical Read-only mode", None
            if repo_subpath and subcmd == "cat-file":
                return False, "git cat-file is forbidden when canonical-readonly is confined to repo_subpath", None

            allowed_bool, allowed_val = _GIT_ALLOWED_SUBCMD_FLAGS[subcmd]
            clean_sub_args: list[str] = []
            j = 0
            after_dd = False
            pos_before_dd: list[str] = []
            pos_before_dd_indices: list[int] = []
            pathspecs_after_dd: list[str] = []
            has_rev_colon_path = False

            def _in_authorized_subpath(rel_candidate: str, anchor: Path) -> bool:
                if not repo_subpath:
                    return True
                norm_c = Path(os.path.normpath(str(anchor / rel_candidate)))
                return norm_c == eff_repo_root or norm_c.is_relative_to(eff_repo_root)

            def _pin_commit_ref(ref_spec: str) -> str:
                for sep in ("...", ".."):
                    if sep in ref_spec:
                        left, right = ref_spec.split(sep, 1)
                        left_p = f"{left}^{{commit}}" if left else ""
                        right_p = f"{right}^{{commit}}" if right else ""
                        return f"{left_p}{sep}{right_p}"
                return f"{ref_spec}^{{commit}}"

            while j < len(sub_args):
                sa = sub_args[j]
                if not after_dd and sa == "--":
                    after_dd = True
                    clean_sub_args.append("--")
                    j += 1
                    continue
                if not after_dd and sa.startswith("-"):
                    # Handle `--flag=val` only if flag is in allowed_val!
                    if "=" in sa:
                        fk, fv = sa.split("=", 1)
                        if fk not in allowed_val or not fv or any(ch in fv for ch in ("\x00", "\n", "\r")):
                            return False, f"disallowed git {subcmd} flag {sa!r}", None
                        clean_sub_args.append(sa)
                        j += 1
                        continue
                    if sa in allowed_bool:
                        if repo_subpath and subcmd == "ls-tree" and sa == "--full-tree":
                            return False, f"git ls-tree --full-tree is forbidden under repo_subpath {repo_subpath!r}", None
                        clean_sub_args.append(sa)
                        j += 1
                        continue
                    if sa in allowed_val:
                        if j + 1 >= len(sub_args) or not sub_args[j + 1]:
                            return False, f"missing value for git {subcmd} flag {sa!r}", None
                        val = sub_args[j + 1]
                        if sa in {"-n", "--max-count", "-U"} and not _POSITIVE_INT_RE.fullmatch(val):
                            return False, f"git {subcmd} {sa} requires a positive integer", None
                        clean_sub_args.extend([sa, val])
                        j += 2
                        continue
                    return False, f"disallowed git {subcmd} flag {sa!r} in Canonical Read-only mode", None
                # Positional / ref / pathspec validation: strictly forbid absolute/home/traversal/sensitive paths!
                if sa.startswith(("/", "~")) or ".." in sa.split("/"):
                    return False, f"git {subcmd} argument outside canonical_root refused: {sa!r}", None
                if ":" in sa:
                    has_rev_colon_path = True
                    _rev_part, path_part = sa.split(":", 1)
                    if path_part.startswith(("/", "~")) or ".." in path_part.split("/"):
                        return False, f"git {subcmd} ref:path traversal refused: {sa!r}", None
                    if path_part and is_protected_or_sensitive_path(canonical_root / path_part, extra_forbidden_roots=forbidden_roots):
                        return False, f"git {subcmd} protected/sensitive path refused: {sa!r}", None
                    if repo_subpath and (not path_part or not _in_authorized_subpath(path_part, canonical_root)):
                        return False, f"git {subcmd} ref:path {sa!r} is outside authorized repo_subpath {repo_subpath!r}", None
                else:
                    if is_protected_or_sensitive_path(git_dir_target / sa, extra_forbidden_roots=forbidden_roots):
                        return False, f"git {subcmd} protected/sensitive path refused: {sa!r}", None
                    if after_dd and repo_subpath and not _in_authorized_subpath(sa, git_dir_target):
                        return False, f"git {subcmd} pathspec {sa!r} is outside authorized repo_subpath {repo_subpath!r}", None
                    cand_fs = git_dir_target / sa
                    if cand_fs.exists() or cand_fs.is_symlink():
                        _validate_canonical_read_path(
                            str(cand_fs),
                            base_dir=git_dir_target,
                            allowed_roots=(eff_repo_root,) if repo_subpath else (canonical_root,),
                            forbidden_roots=forbidden_roots,
                        )
                if after_dd:
                    pathspecs_after_dd.append(sa)
                else:
                    pos_before_dd.append(sa)
                    pos_before_dd_indices.append(len(clean_sub_args))
                clean_sub_args.append(sa)
                j += 1

            if repo_subpath:
                rel_sub = (
                    eff_repo_root.relative_to(git_dir_target).as_posix()
                    if eff_repo_root.is_relative_to(git_dir_target)
                    else "."
                )
                if subcmd == "blame":
                    target_candidates = pathspecs_after_dd or pos_before_dd[-1:]
                    if not target_candidates or not all(
                        _in_authorized_subpath(p, git_dir_target) for p in target_candidates
                    ):
                        return False, f"git blame target must be inside authorized repo_subpath {repo_subpath!r}", None
                elif subcmd == "ls-tree":
                    if len(pos_before_dd) < 1:
                        return False, "git ls-tree requires a tree-ish ref", None
                    tree_ref = pos_before_dd[0]
                    if ":" not in tree_ref:
                        clean_sub_args[pos_before_dd_indices[0]] = f"{tree_ref}^{{commit}}"
                    if len(pos_before_dd) == 1 and not pathspecs_after_dd:
                        if ":" not in tree_ref:
                            clean_sub_args.append(rel_sub)
                    else:
                        for p in pos_before_dd[1:] + pathspecs_after_dd:
                            if not _in_authorized_subpath(p, git_dir_target):
                                return False, f"git ls-tree path {p!r} is outside authorized repo_subpath {repo_subpath!r}", None
                elif subcmd in {"status", "diff", "log", "ls-files", "grep"}:
                    if not after_dd:
                        clean_sub_args.extend(["--", rel_sub])
                    elif not pathspecs_after_dd:
                        clean_sub_args.append(rel_sub)
                elif subcmd == "show":
                    if has_rev_colon_path:
                        if after_dd or pathspecs_after_dd or any(":" not in p for p in pos_before_dd):
                            return (
                                False,
                                f"git show cannot mix ref:path with bare revisions or pathspecs under repo_subpath {repo_subpath!r}",
                                None,
                            )
                    else:
                        for idx_pos, sa_ref in zip(pos_before_dd_indices, pos_before_dd, strict=True):
                            cand_ref_fs = git_dir_target / sa_ref
                            if not (cand_ref_fs.exists() or cand_ref_fs.is_symlink()):
                                clean_sub_args[idx_pos] = _pin_commit_ref(sa_ref)
                        if not after_dd:
                            clean_sub_args.extend(["--", rel_sub])
                        elif not pathspecs_after_dd:
                            clean_sub_args.append(rel_sub)

            rewritten = [
                "git",
                "--no-pager",
                "--no-optional-locks",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "diff.external=",
                "-c",
                "core.pager=cat",
                "-C",
                str(git_dir_target),
                subcmd,
                *clean_sub_args,
            ]
            return True, "", shlex.join(rewritten)

        return (
            False,
            f"command {raw_prog!r} is forbidden in Canonical Read-only mode (no arbitrary host commands)",
            None,
        )
    except ValueError as exc:
        return False, str(exc), None


_CANONICAL_BWRAP_COMPUTE_PROGS = frozenset({"python3", "python", "pytest", "sqlite3", "ruff", "uv"})
_CANONICAL_BWRAP_FORBIDDEN_PROGS = frozenset({
    "agent-session",
    "research-workspace",
    "worktree-controller",
    "worktree-session",
    "git-finalize",
    "ssh",
    "scp",
    "curl",
    "wget",
})


def _maybe_rewrite_canonical_bwrap_compute(
    cmd: str,
    *,
    effective_read_root: Path,
    outbox_dir: Path | None,
    eff_base: Path,
    cfg: GuardConfig,
    allow_compute: bool,
) -> tuple[bool, str | None]:
    """Route recognized compute commands inside canonical-readonly v2 into inner `/usr/bin/bwrap` (`_canonical-exec`).

    Preserves fail-closed PreToolUse denial for governance/exfil commands, arbitrary host commands,
    and subpath boundaries (binds only ``effective_read_root`` RO and ``outbox_dir`` RW).
    """
    if not cmd or not cmd.strip() or "\x00" in cmd:
        return False, None
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return False, None
    if not tokens:
        return False, None
    if tokens[0] == "rclone":
        from agent_toolchain import canonical_sandbox as cs

        try:
            roots = (effective_read_root,) if outbox_dir is None else (effective_read_root, outbox_dir)
            cs.validate_rclone_args(tokens[1:], cwd=eff_base, data_roots=roots)
        except cs.CanonicalSandboxError:
            return False, None
        inner_command = [cs.SYSTEM_RCLONE, *tokens[1:]]
    else:
        if not allow_compute or tokens[0] not in _CANONICAL_BWRAP_COMPUTE_PROGS:
            return False, None
        for tok in tokens:
            for bad in _CANONICAL_BWRAP_FORBIDDEN_PROGS:
                if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(bad)}(?![A-Za-z0-9_-])", tok):
                    return False, None
        inner_command = ["/bin/bash", "-c", cmd]
    rw_prefix = _resolve_rw_exec_prefix(cfg)
    if not rw_prefix:
        return False, None
    argv = [*rw_prefix, "_canonical-exec", "--canonical-root", str(effective_read_root)]
    if outbox_dir is not None:
        argv.extend(["--outbox-dir", str(outbox_dir)])
    if eff_base != effective_read_root and eff_base.is_relative_to(effective_read_root):
        rel = eff_base.relative_to(effective_read_root).as_posix()
        if rel and rel != ".":
            argv.extend(["--rel-cwd", rel])
    argv.extend(["--", *inner_command])
    return True, shlex.join(argv)


def _verify_session_hook_fingerprint(session: dict[str, Any], cfg: GuardConfig) -> None:
    """Verify the session's `hook_fingerprint` against either AGY `hooks.json` or the `0400` session `--settings` file."""
    expected_hook_fp = session.get("hook_fingerprint")
    if expected_hook_fp is None:
        return
    hook_exe_raw = session.get("hook_exe_realpath")
    hook_exe = Path(str(hook_exe_raw)) if hook_exe_raw else Path(_resolve_rw_exec_prefix(cfg)[0])
    sess_client = str(session.get("client_id") or "agy")
    settings_raw = session.get("settings_path")
    if sess_client in {"claude", "codex", "grok"} and isinstance(settings_raw, str) and settings_raw:
        settings_file = Path(settings_raw)
        try:
            sst = settings_file.lstat()
        except OSError as exc:
            raise ValueError(f"{sess_client} session settings file unavailable: {settings_file}") from exc
        if stat.S_ISLNK(sst.st_mode) or not stat.S_ISREG(sst.st_mode) or sst.st_uid != os.getuid():
            raise ValueError(f"{sess_client} session settings file ownership or type invalid: {settings_file}")
        if stat.S_IMODE(sst.st_mode) != 0o400:
            raise ValueError(
                f"{sess_client} session settings file must remain mode 0400 (got {stat.S_IMODE(sst.st_mode):04o})"
            )
        from agent_toolchain.client_adapters import compute_session_hook_fingerprint

        actual_hook_fp = compute_session_hook_fingerprint(settings_file.read_bytes(), hook_exe)
        if actual_hook_fp != expected_hook_fp:
            raise ValueError(f"{sess_client} session settings or guard binary changed mid-session")
        return

    hooks_path = cfg.agy_hooks_path or (Path.home() / ".gemini" / "config" / "hooks.json")
    actual_hook_fp = compute_agy_hook_fingerprint(hooks_path, hook_exe)
    if actual_hook_fp != expected_hook_fp:
        raise ValueError("AGY hook configuration or guard binary changed mid-session")


def _extract_shell_command_key_and_val(tool_args: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    """Extract `(cmd_key, cmd_val, error_reason)` across AGY (`CommandLine`/`command`) and Codex (`cmd`)."""
    present_keys = [k for k in ("CommandLine", "command", "cmd") if k in tool_args and tool_args[k] is not None]
    if len(present_keys) > 1:
        return None, None, f"ambiguous shell command arguments: {', '.join(present_keys)} provided"
    if not present_keys:
        return None, None, "run_command requires a non-empty CommandLine/command string"
    cmd_key = present_keys[0]
    cmd_val = tool_args.get(cmd_key)
    if not isinstance(cmd_val, str) or not cmd_val.strip() or "\x00" in cmd_val:
        return cmd_key, None, "run_command requires a non-empty CommandLine string without NUL bytes"
    return cmd_key, cmd_val, None


def _evaluate_canonical_readonly_hook(
    session: dict[str, Any],
    payload: Any,
    cfg: GuardConfig,
    *,
    protocol_client: str = "agy",
) -> dict[str, Any]:
    """Enforce fail-closed Canonical Read-only session fence (read repo, write outbox only, no host exec)."""
    forbidden_roots = (cfg.storage.state_root,)
    try:
        can_raw = session.get("canonical_root")
        if not isinstance(can_raw, str) or not can_raw:
            return _format_client_decision(
                _deny("canonical-readonly session missing canonical_root binding"), protocol_client
            )
        canonical_root = Path(can_raw).resolve(strict=True)
        if not canonical_root.is_dir():
            return _format_client_decision(_deny("canonical_root is not a directory"), protocol_client)

        repo_subpath_raw = session.get("repo_subpath")
        repo_subpath = ""
        effective_read_root = canonical_root
        if repo_subpath_raw is not None:
            if not isinstance(repo_subpath_raw, str):
                return _format_client_decision(
                    _deny("canonical-readonly session has malformed repo_subpath"), protocol_client
                )
            repo_subpath = repo_subpath_raw.strip().strip("/")
            if repo_subpath:
                if any(ch in repo_subpath for ch in ("\x00", "\r", "\n")) or any(
                    p in {"", ".", "..", ".git"} for p in repo_subpath.split("/")
                ):
                    return _format_client_decision(
                        _deny(f"canonical-readonly session has invalid repo_subpath: {repo_subpath!r}"),
                        protocol_client,
                    )
                cur_sub = canonical_root
                for part in repo_subpath.split("/"):
                    cur_sub = cur_sub / part
                    cst = cur_sub.lstat()
                    if stat.S_ISLNK(cst.st_mode):
                        return _format_client_decision(
                            _deny(f"canonical-readonly repo_subpath contains symlink: {repo_subpath!r}"),
                            protocol_client,
                        )
                sub_res = cur_sub.resolve(strict=True)
                if sub_res != canonical_root and not sub_res.is_relative_to(canonical_root):
                    return _format_client_decision(
                        _deny(f"canonical-readonly repo_subpath escapes canonical_root: {repo_subpath!r}"),
                        protocol_client,
                    )
                effective_read_root = sub_res

        outbox_raw = session.get("outbox_dir")
        outbox_dir: Path | None = None
        if outbox_raw is not None:
            if not isinstance(outbox_raw, str) or not outbox_raw:
                return _format_client_decision(
                    _deny("canonical-readonly session has malformed outbox_dir"), protocol_client
                )
            outbox_dir = _validate_outbox_safe_for_canonical(
                Path(outbox_raw), canonical_root, forbidden_roots
            )

        _verify_session_hook_fingerprint(session, cfg)
    except Exception as exc:
        return _format_client_decision(
            _deny(f"canonical-readonly session verification error: {exc}"), protocol_client
        )

    event_name, tool_name, tool_args, parse_err = _parse_hook_event_and_tool(payload, protocol_client)
    if event_name == "SessionStart":
        return _evaluate_session_start_hook(session, payload, protocol_client)
    if parse_err is not None or tool_name is None or tool_args is None:
        return _format_client_decision(
            _deny(parse_err or "invalid hook payload in Canonical Read-only mode"), protocol_client
        )

    if tool_name in UI_ONLY_TOOLS:
        return _format_client_decision(_allow(), protocol_client, original_tool_input=tool_args)

    if tool_name.startswith("mcp__") or tool_name in {"WebFetch", "WebSearch", "web_fetch", "web_search"}:
        return _format_client_decision(
            _deny(
                f"tool {tool_name!r} is forbidden in Canonical Read-only mode "
                "(read via `agent-session fetch request` or upload via `agent-session deliver request`)"
            ),
            protocol_client,
            original_tool_input=tool_args,
        )
    if tool_name in {"Agent", "Task", "EnterWorktree"}:
        return _format_client_decision(
            _deny(f"subagent/worktree escape tool {tool_name!r} is forbidden in Canonical Read-only mode"),
            protocol_client,
            original_tool_input=tool_args,
        )

    allowed_read_roots = (effective_read_root, outbox_dir) if outbox_dir is not None else (effective_read_root,)
    if all(k in session for k in ("session_id", "boot_id", "pid", "start_ticks")):
        allowed_read_roots += (drive_fetch.guarded_inbox(session),)
    default_repo_base = effective_read_root if effective_read_root.is_dir() else effective_read_root.parent

    raw_cwd = payload.get("cwd") if isinstance(payload, dict) else None
    cwd_valid = False
    base_dir = default_repo_base
    if isinstance(raw_cwd, str) and raw_cwd.strip():
        try:
            base_dir = _validate_canonical_read_path(
                raw_cwd,
                base_dir=default_repo_base,
                allowed_roots=allowed_read_roots,
                forbidden_roots=forbidden_roots,
            )
            cwd_valid = True
        except ValueError:
            cwd_valid = False
            base_dir = default_repo_base

    if tool_name in READ_TOOLS:
        try:
            _reject_unexpected_path_keys(tool_args, set(READ_PATH_KEYS), tool_name)
            found_any = False
            overwrites: dict[str, Any] = {}
            want_scan = tool_name in READ_DIR_TOOLS
            for key in READ_PATH_KEYS:
                if key not in tool_args or tool_args[key] is None:
                    continue
                val = tool_args[key]
                if isinstance(val, str):
                    resolved = _validate_canonical_read_path(
                        val,
                        base_dir=base_dir,
                        allowed_roots=allowed_read_roots,
                        forbidden_roots=forbidden_roots,
                        scan_dir=want_scan,
                    )
                    found_any = True
                    if val != str(resolved):
                        overwrites[key] = str(resolved)
                elif isinstance(val, list) and all(isinstance(it, str) and it.strip() for it in val):
                    out_list: list[str] = []
                    changed = False
                    for it in val:
                        resolved = _validate_canonical_read_path(
                            it,
                            base_dir=base_dir,
                            allowed_roots=allowed_read_roots,
                            forbidden_roots=forbidden_roots,
                            scan_dir=want_scan,
                        )
                        out_list.append(str(resolved))
                        if it != str(resolved):
                            changed = True
                    found_any = True
                    if changed:
                        overwrites[key] = out_list
                else:
                    raise ValueError(f"invalid path argument type for {key!r}")
            if not found_any:
                if tool_name in READ_DIR_TOOLS and cwd_valid:
                    _scan_canonical_dir_safe(
                        base_dir, allowed_roots=allowed_read_roots, forbidden_roots=forbidden_roots
                    )
                else:
                    raise ValueError(
                        f"read tool {tool_name!r} missing required path argument (or payload cwd is outside allowed roots)"
                    )
        except ValueError as exc:
            return _format_client_decision(_deny(str(exc)), protocol_client, original_tool_input=tool_args)
        return _format_client_decision(
            _allow(overwrite=overwrites or None), protocol_client, original_tool_input=tool_args
        )

    if tool_name in WRITE_TOOLS:
        if outbox_dir is None:
            return _format_client_decision(
                _deny("write tools are forbidden in Canonical Read-only mode without an admitted outbox"),
                protocol_client,
                original_tool_input=tool_args,
            )
        try:
            overwrites = _extract_and_validate_write_paths(
                tool_name,
                tool_args,
                work_dir=outbox_dir,
                readonly_dir=canonical_root,
            )
        except ValueError as exc:
            return _format_client_decision(
                _deny(f"canonical-readonly write refused (writes permitted only in admitted outbox): {exc}"),
                protocol_client,
                original_tool_input=tool_args,
            )
        return _format_client_decision(
            _allow(overwrite=overwrites or None), protocol_client, original_tool_input=tool_args
        )

    if tool_name in SHELL_TOOLS:
        if (
            tool_args.get("IsDaemon") is True
            or tool_args.get("isDaemon") is True
            or tool_args.get("run_in_background") is True
        ):
            return _format_client_decision(
                _deny("IsDaemon / background shell execution is forbidden in Canonical Read-only mode"),
                protocol_client,
                original_tool_input=tool_args,
            )
        try:
            _reject_unexpected_path_keys(tool_args, {"Cwd", "cwd", "workdir"}, tool_name)
        except ValueError as exc:
            return _format_client_decision(_deny(str(exc)), protocol_client, original_tool_input=tool_args)
        if sum(1 for k in ("Cwd", "cwd", "workdir") if k in tool_args and tool_args[k] is not None) > 1:
            return _format_client_decision(
                _deny("ambiguous run_command arguments: multiple Cwd/cwd/workdir keys provided"),
                protocol_client,
                original_tool_input=tool_args,
            )
        cmd_key, cmd_val, cmd_err = _extract_shell_command_key_and_val(tool_args)
        if cmd_err is not None or cmd_key is None or cmd_val is None:
            return _format_client_decision(
                _deny(cmd_err or "run_command requires a non-empty CommandLine string"),
                protocol_client,
                original_tool_input=tool_args,
            )
        cwd_key = next((k for k in ("Cwd", "cwd", "workdir") if k in tool_args and tool_args[k] is not None), None)
        override_cwd = tool_args.get(cwd_key) if cwd_key else None
        overwrites = {}
        if override_cwd is not None:
            if not isinstance(override_cwd, str) or not override_cwd.strip():
                return _format_client_decision(
                    _deny("invalid Cwd in run_command"), protocol_client, original_tool_input=tool_args
                )
            try:
                eff_base = _validate_canonical_read_path(
                    override_cwd,
                    base_dir=canonical_root,
                    allowed_roots=allowed_read_roots,
                    forbidden_roots=forbidden_roots,
                )
            except ValueError as exc:
                return _format_client_decision(
                    _deny(f"run_command Cwd refused: {exc}"), protocol_client, original_tool_input=tool_args
                )
            if not eff_base.is_dir():
                return _format_client_decision(
                    _deny("run_command Cwd must be a directory"), protocol_client, original_tool_input=tool_args
                )
            if cwd_key and override_cwd != str(eff_base):
                overwrites[cwd_key] = str(eff_base)
        else:
            if not cwd_valid:
                return _format_client_decision(
                    _deny("run_command without explicit Cwd refused when session payload cwd is outside allowed roots"),
                    protocol_client,
                    original_tool_input=tool_args,
                )
            eff_base = base_dir

        ok_cmd, err_reason, rewritten_cmd = _validate_and_rewrite_canonical_command(
            cmd_val,
            canonical_root=canonical_root,
            base_dir=eff_base,
            allowed_roots=allowed_read_roots,
            forbidden_roots=forbidden_roots,
            repo_subpath=repo_subpath,
            effective_read_root=effective_read_root,
        )
        if not ok_cmd or rewritten_cmd is None:
            bwrap_ok, bwrap_rewritten = _maybe_rewrite_canonical_bwrap_compute(
                cmd_val,
                effective_read_root=effective_read_root,
                outbox_dir=outbox_dir,
                eff_base=eff_base,
                cfg=cfg,
                allow_compute=(session.get("compute_boundary") == "inner-bwrap-v2" and outbox_dir is not None),
            )
            if bwrap_ok and bwrap_rewritten is not None:
                ok_cmd = True
                rewritten_cmd = bwrap_rewritten
        if not ok_cmd or rewritten_cmd is None:
            return _format_client_decision(_deny(err_reason), protocol_client, original_tool_input=tool_args)
        if cmd_key and rewritten_cmd != cmd_val:
            overwrites[cmd_key] = rewritten_cmd
        return _format_client_decision(
            _allow(overwrite=overwrites or None), protocol_client, original_tool_input=tool_args
        )

    return _format_client_decision(
        _deny(f"tool {tool_name!r} is forbidden in Canonical Read-only mode"),
        protocol_client,
        original_tool_input=tool_args,
    )


def evaluate_pretool_hook(
    payload: Any,
    *,
    config: GuardConfig | None = None,
) -> dict[str, Any]:
    """Evaluate one AGY, Claude Code (`2.1.332`), Codex, or Grok PreToolUse/SessionStart hook payload."""
    cfg = config if config is not None else GuardConfig()
    protocol_client = _detect_protocol_client(payload, None, cfg)
    try:
        session = find_matching_ancestor_session(cfg.storage, start_pid=cfg.start_pid)
    except WorkspaceError as exc:
        return _format_client_decision(
            _deny(f"session authority verification failed ({exc.code}): {exc.reason}"),
            protocol_client,
        )
    except Exception as exc:
        return _format_client_decision(
            _deny(f"unexpected session lookup failure: {exc}"),
            protocol_client,
        )

    protocol_client = _detect_protocol_client(payload, session, cfg)

    # Genuine non-guarded session -> zero interference.
    if session is None:
        if isinstance(payload, dict) and (
            payload.get("hook_event_name") in {"SessionStart", "session_start"}
            or payload.get("hookEventName") in {"SessionStart", "session_start"}
        ):
            return _evaluate_session_start_hook(None, payload, protocol_client)
        return _format_client_decision(_allow(), protocol_client)

    if session.get("session_mode") == "canonical-readonly":
        return _evaluate_canonical_readonly_hook(
            session, payload, cfg, protocol_client=protocol_client
        )

    # Inside an active Research Workspace session -> strictly fail-closed default-deny!
    has_active_op = False
    try:
        workspace_id = str(session["workspace_id"])
        session_id = str(session["session_id"])
        _ws_dir, _mpath, _apath, lock_path = _workspace_paths(cfg.storage.state_root, workspace_id)
        with _file_lock(lock_path):
            record, _key, _mp, _ap, _lp = load_and_verify_workspace(
                cfg.storage, workspace_id, verify_readonly_snapshot=True
            )
            if record["grant_sha256"] != session.get("grant_sha256"):
                return _format_client_decision(
                    _deny("session grant_sha256 disagrees with workspace manifest"), protocol_client
                )
            if record["state"] == "ARCHIVED":
                return _format_client_decision(
                    _deny(f"workspace {workspace_id!r} is ARCHIVED"), protocol_client
                )
            if session.get("require_active_session") is True or record.get("active_session") is not None:
                active_sess = record.get("active_session")
                if not isinstance(active_sess, dict) or active_sess.get("session_id") != session_id:
                    return _format_client_decision(
                        _deny(
                            f"workspace {workspace_id!r} active_session does not match session {session_id!r}"
                        ),
                        protocol_client,
                    )
                if active_sess.get("phase") == "RUNNING" and not is_process_identity_alive(
                    active_sess.get("client_process")
                ):
                    return _format_client_decision(
                        _deny(f"active_session {session_id!r} client process is not alive"),
                        protocol_client,
                    )

            work_dir = Path(record["work_dir"]).resolve(strict=True)
            readonly_dir = Path(record["readonly_dir"]).resolve(strict=True)
            if str(work_dir) != session.get("work_dir") or str(readonly_dir) != session.get("readonly_dir"):
                return _format_client_decision(
                    _deny("session directory binding disagrees with workspace manifest"),
                    protocol_client,
                )
            verify_workspace_no_customization_dirs(work_dir, readonly_dir)
            _verify_session_hook_fingerprint(session, cfg)

            has_active_op = (
                record.get("active_execution") is not None or record.get("active_delivery") is not None
            )
    except WorkspaceError as exc:
        return _format_client_decision(
            _deny(f"workspace verification failed ({exc.code}): {exc.reason}"), protocol_client
        )
    except Exception as exc:
        return _format_client_decision(
            _deny(f"workspace verification error: {exc}"), protocol_client
        )

    event_name, tool_name, tool_args, parse_err = _parse_hook_event_and_tool(payload, protocol_client)
    if event_name == "SessionStart":
        return _evaluate_session_start_hook(session, payload, protocol_client)
    if parse_err is not None or tool_name is None or tool_args is None:
        return _format_client_decision(
            _deny(parse_err or "invalid hook payload in Research Workspace mode"), protocol_client
        )

    raw_cwd = payload.get("cwd") if isinstance(payload, dict) else None
    base_dir = work_dir
    if isinstance(raw_cwd, str) and raw_cwd.strip():
        try:
            cand_cwd = _normalize_target_lexical(raw_cwd, work_dir)
            _validate_path_within_roots(cand_cwd, (work_dir, readonly_dir), writable=False, scan_dir_tree=False)
            base_dir = cand_cwd
        except ValueError:
            # If payload cwd itself is outside workspace, relative paths will not default outside.
            base_dir = work_dir

    # 1. Pure UI non-I/O tools.
    if tool_name in UI_ONLY_TOOLS:
        return _format_client_decision(_allow(), protocol_client, original_tool_input=tool_args)

    # NotebookEdit / edit_notebook is strictly forbidden in offline/governed RWS sessions by policy
    # unless explicitly inside work_dir; Claude's settings.json also denies NotebookEdit in offline mode.
    if tool_name.startswith("mcp__") or tool_name in {"WebFetch", "WebSearch", "web_fetch", "web_search"}:
        return _format_client_decision(
            _deny(
                f"tool {tool_name!r} is forbidden in Research Workspace mode "
                "(read Drive via `agent-session fetch request` or use the workspace egress proxy)"
            ),
            protocol_client,
            original_tool_input=tool_args,
        )
    if tool_name in {"Agent", "Task", "EnterWorktree"}:
        return _format_client_decision(
            _deny(f"subagent/worktree escape tool {tool_name!r} is forbidden in Research Workspace mode"),
            protocol_client,
            original_tool_input=tool_args,
        )

    # Prevent parallel file-tool vs sandbox-exec/deliver TOCTOU races.
    if tool_name in (READ_TOOLS | WRITE_TOOLS | SHELL_TOOLS) and has_active_op:
        return _format_client_decision(
            _deny("cannot run file or shell tool while another sandbox execution or delivery is active"),
            protocol_client,
            original_tool_input=tool_args,
        )

    # 2. File & directory read tools (canonicalize paths via overwrite, zero symlinks/hardlinks).
    if tool_name in READ_TOOLS:
        try:
            default_cwd = None
            if isinstance(raw_cwd, str) and raw_cwd.strip():
                cand = _normalize_target_lexical(raw_cwd, work_dir)
                _validate_path_within_roots(cand, (work_dir, readonly_dir), writable=False, scan_dir_tree=False)
                default_cwd = cand
            elif tool_name in READ_DIR_TOOLS:
                default_cwd = work_dir
            overwrites = _extract_and_validate_read_paths(
                tool_name,
                tool_args,
                default_cwd,
                inbox=drive_fetch.guarded_inbox(session),
                base_dir=base_dir,
                work_dir=work_dir,
                readonly_dir=readonly_dir,
            )
        except ValueError as exc:
            return _format_client_decision(_deny(str(exc)), protocol_client, original_tool_input=tool_args)
        return _format_client_decision(
            _allow(overwrite=overwrites or None), protocol_client, original_tool_input=tool_args
        )

    # 3. File write tools (strictly inside work_dir only, zero symlinks/hardlinks, no .agents/.gemini/.git).
    if tool_name in WRITE_TOOLS:
        try:
            overwrites = _extract_and_validate_write_paths(
                tool_name,
                tool_args,
                work_dir=work_dir,
                readonly_dir=readonly_dir,
            )
        except ValueError as exc:
            return _format_client_decision(_deny(str(exc)), protocol_client, original_tool_input=tool_args)
        return _format_client_decision(
            _allow(overwrite=overwrites or None), protocol_client, original_tool_input=tool_args
        )

    # 4. Shell execution tool: forbid IsDaemon/background, canonicalize Cwd, propagate --rel-cwd, rewrite CommandLine.
    if tool_name in SHELL_TOOLS:
        if (
            tool_args.get("IsDaemon") is True
            or tool_args.get("isDaemon") is True
            or tool_args.get("run_in_background") is True
        ):
            return _format_client_decision(
                _deny("IsDaemon / background shell execution is forbidden in Research Workspace mode"),
                protocol_client,
                original_tool_input=tool_args,
            )
        try:
            _reject_unexpected_path_keys(tool_args, {"Cwd", "cwd", "workdir"}, tool_name)
        except ValueError as exc:
            return _format_client_decision(_deny(str(exc)), protocol_client, original_tool_input=tool_args)
        if sum(1 for k in ("Cwd", "cwd", "workdir") if k in tool_args and tool_args[k] is not None) > 1:
            return _format_client_decision(
                _deny("ambiguous run_command arguments: multiple Cwd/cwd/workdir keys provided"),
                protocol_client,
                original_tool_input=tool_args,
            )

        cmd_key, cmd_val, cmd_err = _extract_shell_command_key_and_val(tool_args)
        if cmd_err is not None or cmd_key is None or cmd_val is None:
            return _format_client_decision(
                _deny(cmd_err or "run_command requires a non-empty CommandLine string without NUL bytes"),
                protocol_client,
                original_tool_input=tool_args,
            )

        cwd_key = next((k for k in ("Cwd", "cwd", "workdir") if k in tool_args and tool_args[k] is not None), None)
        override_cwd = tool_args.get(cwd_key) if cwd_key else None
        rel_cwd: str | None = None
        overwrites = {}
        if override_cwd is not None:
            if not isinstance(override_cwd, str) or not override_cwd.strip():
                return _format_client_decision(
                    _deny("invalid Cwd in run_command"), protocol_client, original_tool_input=tool_args
                )
            try:
                mapped_cwd, _was_virtual = _map_virtual_sandbox_path(
                    override_cwd,
                    work_dir=work_dir,
                    readonly_dir=readonly_dir,
                    allow_readonly=False,
                )
                norm_cwd = _normalize_target_lexical(mapped_cwd, work_dir)
                _validate_path_within_roots(norm_cwd, (work_dir,), writable=False, scan_dir_tree=False)
                rel = norm_cwd.relative_to(work_dir).as_posix()
                if rel and rel != ".":
                    rel_cwd = rel
                if cwd_key and override_cwd != str(norm_cwd):
                    overwrites[cwd_key] = str(norm_cwd)
            except ValueError as exc:
                return _format_client_decision(
                    _deny(f"run_command Cwd refused: {exc}"), protocol_client, original_tool_input=tool_args
                )
        elif base_dir != work_dir and base_dir.is_relative_to(work_dir):
            rel = base_dir.relative_to(work_dir).as_posix()
            if rel and rel != ".":
                rel_cwd = rel

        if cmd_val.lstrip().startswith("agent-session "):
            try:
                tokens = shlex.split(cmd_val)
            except ValueError as exc:
                return _format_client_decision(_deny(str(exc)), protocol_client)
            if tokens[:2] == ["agent-session", "fetch"]:
                ok, reason, command = _validate_canonical_agent_session(
                    tokens[1:], canonical_root=work_dir, base_dir=base_dir,
                    allowed_roots=(work_dir,), forbidden_roots=(cfg.storage.state_root,),
                )
                if not ok:
                    return _format_client_decision(_deny(reason), protocol_client)
                overwrites[cmd_key] = command
                return _format_client_decision(_allow(overwrite=overwrites), protocol_client, original_tool_input=tool_args)
        b64_cmd = base64.b64encode(cmd_val.encode("utf-8")).decode("ascii")
        exec_argv = [
            *_resolve_rw_exec_prefix(cfg),
            "_session-exec",
            "--session-id",
            session_id,
            "--b64-cmd",
            b64_cmd,
        ]
        if rel_cwd is not None:
            exec_argv.extend(["--rel-cwd", rel_cwd])
        overwrites[str(cmd_key)] = shlex.join(exec_argv)
        return _format_client_decision(
            _allow(overwrite=overwrites), protocol_client, original_tool_input=tool_args
        )

    # 5. Default-deny ALL other tools (network, subagents, workflows, swarm, browser, MCP, unknown).
    return _format_client_decision(
        _deny(f"tool {tool_name!r} is forbidden in Research Workspace mode"),
        protocol_client,
        original_tool_input=tool_args,
    )


def run_guard_hook(
    *,
    stdin: IO[str] | None = None,
    stdout: IO[str] | None = None,
    config: GuardConfig | None = None,
) -> int:
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    cfg = config if config is not None else GuardConfig()
    protocol_client = cfg.client_id or "agy"
    try:
        raw_input = in_stream.read()
        if not raw_input.strip():
            # Still check lineage: genuine non-research sessions return allow; research sessions fail closed!
            session = find_matching_ancestor_session(cfg.storage, start_pid=cfg.start_pid)
            protocol_client = _detect_protocol_client(None, session, cfg)
            base_dec = _allow() if session is None else _deny("empty hook payload")
            decision = _format_client_decision(base_dec, protocol_client)
        else:
            try:
                payload = json.loads(raw_input)
            except json.JSONDecodeError as exc:
                session = find_matching_ancestor_session(cfg.storage, start_pid=cfg.start_pid)
                protocol_client = _detect_protocol_client(None, session, cfg)
                base_dec = _allow() if session is None else _deny(f"corrupt JSON hook payload: {exc}")
                decision = _format_client_decision(base_dec, protocol_client)
            else:
                decision = evaluate_pretool_hook(payload, config=cfg)
    except Exception as exc:
        decision = _format_client_decision(_deny(f"guard failed closed: {exc}"), protocol_client)

    out_stream.write(json.dumps(decision, ensure_ascii=False, separators=(",", ":")) + "\n")
    out_stream.flush()
    return 0


__all__ = [
    "FORBIDDEN_WRITE_DIRS",
    "GUARD_HOOK_PROTOCOL",
    "GUARD_HOOK_PROTOCOL_VERSION",
    "READ_TOOLS",
    "SHELL_TOOLS",
    "TOOL_VERSION",
    "UI_ONLY_TOOLS",
    "WRITE_TOOLS",
    "GuardConfig",
    "compute_agy_hook_fingerprint",
    "evaluate_pretool_hook",
    "guard_protocol_info",
    "is_safe_owner_and_mode",
    "run_guard_hook",
]
