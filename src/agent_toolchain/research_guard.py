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
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import stat
import sys
from typing import IO, Any

from agent_toolchain import __version__
from agent_toolchain.research_workspace import (
    FORBIDDEN_WORKSPACE_DIRS,
    StorageConfig,
    WorkspaceError,
    _file_lock,
    _workspace_paths,
    find_matching_ancestor_session,
    is_process_identity_alive,
    load_and_verify_workspace,
    verify_workspace_no_customization_dirs,
)

TOOL_VERSION = __version__
GUARD_HOOK_PROTOCOL = "research-guard-hook/v1"
GUARD_HOOK_PROTOCOL_VERSION = 1

UI_ONLY_TOOLS = frozenset({"ask_question", "update_steps"})

READ_FILE_TOOLS = frozenset(
    {
        "read_file",
        "view_file",
        "view_file_outline",
        "view_code_item",
    }
)
READ_DIR_TOOLS = frozenset(
    {
        "find_by_name",
        "grep_search",
        "list_dir",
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
    }
)

SHELL_TOOLS = frozenset({"run_command"})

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
    "dir",
    "directory",
    "root",
)
WRITE_PATH_KEYS = ("Path", "AbsolutePath", "TargetFile", "file_path", "path")
NOTEBOOK_PATH_KEYS = ("Path", "TargetNotebook", "notebook_path", "file_path", "path")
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


def is_safe_owner_and_mode(st: os.stat_result, *, allow_root: bool = False) -> bool:
    """Verify file is owned by current UID (or root if allowed) and not writable by other users.

    Allows standard Linux User Private Group (`umask 0002`, e.g. `0775` created by `uv tool install`
    on Ubuntu) ONLY when `st_uid == os.getuid()`, `st_gid == os.getgid()`, and the group has no
    other members. World-writable (`0o002`) or shared-group-writable files are always refused.
    """
    uid = os.getuid()
    allowed_uids = (0, uid) if allow_root else (uid,)
    if st.st_uid not in allowed_uids:
        return False
    if st.st_mode & 0o002:
        return False
    if (st.st_mode & 0o020) == 0:
        return True
    if st.st_uid != uid or st.st_gid != os.getgid():
        return False
    try:
        user_name = pwd.getpwuid(uid).pw_name
        group_entry = grp.getgrgid(st.st_gid)
    except KeyError:
        return False
    other_members = [m for m in group_entry.gr_mem if m != user_name]
    return not other_members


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
) -> dict[str, Any]:
    _reject_unexpected_path_keys(tool_args, set(READ_PATH_KEYS), tool_name)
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
                (work_dir, readonly_dir),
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
                    (work_dir, readonly_dir),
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
                (work_dir, readonly_dir),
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
    keys = NOTEBOOK_PATH_KEYS if tool_name == "edit_notebook" else WRITE_PATH_KEYS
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


def evaluate_pretool_hook(
    payload: Any,
    *,
    config: GuardConfig | None = None,
) -> dict[str, Any]:
    """Evaluate one AGY PreToolUse hook payload using /proc lineage authority."""
    cfg = config if config is not None else GuardConfig()
    try:
        session = find_matching_ancestor_session(cfg.storage, start_pid=cfg.start_pid)
    except WorkspaceError as exc:
        return _deny(f"session authority verification failed ({exc.code}): {exc.reason}")
    except Exception as exc:
        return _deny(f"unexpected session lookup failure: {exc}")

    # Genuine non-research session -> zero interference.
    if session is None:
        return _allow()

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
                return _deny("session grant_sha256 disagrees with workspace manifest")
            if record["state"] == "ARCHIVED":
                return _deny(f"workspace {workspace_id!r} is ARCHIVED")
            if session.get("require_active_session") is True or record.get("active_session") is not None:
                active_sess = record.get("active_session")
                if not isinstance(active_sess, dict) or active_sess.get("session_id") != session_id:
                    return _deny(
                        f"workspace {workspace_id!r} active_session does not match session {session_id!r}"
                    )
                if active_sess.get("phase") == "RUNNING" and not is_process_identity_alive(
                    active_sess.get("client_process")
                ):
                    return _deny(f"active_session {session_id!r} client process is not alive")

            work_dir = Path(record["work_dir"]).resolve(strict=True)
            readonly_dir = Path(record["readonly_dir"]).resolve(strict=True)
            if str(work_dir) != session.get("work_dir") or str(readonly_dir) != session.get("readonly_dir"):
                return _deny("session directory binding disagrees with workspace manifest")
            verify_workspace_no_customization_dirs(work_dir, readonly_dir)

            expected_hook_fp = session.get("hook_fingerprint")
            if expected_hook_fp is not None:
                hooks_path = cfg.agy_hooks_path or (Path.home() / ".gemini" / "config" / "hooks.json")
                hook_exe_raw = session.get("hook_exe_realpath")
                hook_exe = Path(str(hook_exe_raw)) if hook_exe_raw else Path(_resolve_rw_exec_prefix(cfg)[0])
                actual_hook_fp = compute_agy_hook_fingerprint(hooks_path, hook_exe)
                if actual_hook_fp != expected_hook_fp:
                    return _deny("AGY hook configuration or guard binary changed mid-session")

            has_active_op = (
                record.get("active_execution") is not None or record.get("active_delivery") is not None
            )
    except WorkspaceError as exc:
        return _deny(f"workspace verification failed ({exc.code}): {exc.reason}")
    except Exception as exc:
        return _deny(f"workspace verification error: {exc}")

    if not isinstance(payload, dict):
        return _deny("hook payload must be a JSON object")
    if payload.get("hookEventName") != "PreToolUse":
        return _deny(f"unexpected hookEventName: {payload.get('hookEventName')!r}")
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return _deny("missing toolCall object")
    tool_name = tool_call.get("name")
    if not isinstance(tool_name, str) or not tool_name:
        return _deny("missing toolCall.name")
    tool_args = tool_call.get("args")
    if tool_args is None:
        tool_args = {}
    if not isinstance(tool_args, dict):
        return _deny("toolCall.args must be a JSON object")

    raw_cwd = payload.get("cwd")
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
        return _allow()

    # Prevent parallel file-tool vs sandbox-exec/deliver TOCTOU races.
    if tool_name in (READ_TOOLS | WRITE_TOOLS | SHELL_TOOLS) and has_active_op:
        return _deny("cannot run file or shell tool while another sandbox execution or delivery is active")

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
                base_dir=base_dir,
                work_dir=work_dir,
                readonly_dir=readonly_dir,
            )
        except ValueError as exc:
            return _deny(str(exc))
        return _allow(overwrite=overwrites or None)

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
            return _deny(str(exc))
        return _allow(overwrite=overwrites or None)

    # 4. Shell execution tool: forbid IsDaemon, canonicalize Cwd, propagate --rel-cwd, rewrite CommandLine.
    if tool_name in SHELL_TOOLS:
        if tool_args.get("IsDaemon") is True or tool_args.get("isDaemon") is True:
            return _deny("IsDaemon is forbidden in Research Workspace mode")
        try:
            _reject_unexpected_path_keys(tool_args, {"Cwd", "cwd"}, tool_name)
        except ValueError as exc:
            return _deny(str(exc))
        if "CommandLine" in tool_args and "command" in tool_args:
            return _deny("ambiguous run_command arguments: both CommandLine and command provided")
        if "Cwd" in tool_args and "cwd" in tool_args:
            return _deny("ambiguous run_command arguments: both Cwd and cwd provided")

        cmd_key = "CommandLine" if "CommandLine" in tool_args else ("command" if "command" in tool_args else None)
        cmd_val = tool_args.get(cmd_key) if cmd_key else None
        if not isinstance(cmd_val, str) or not cmd_val.strip() or "\x00" in cmd_val:
            return _deny("run_command requires a non-empty CommandLine string without NUL bytes")

        cwd_key = "Cwd" if "Cwd" in tool_args else ("cwd" if "cwd" in tool_args else None)
        override_cwd = tool_args.get(cwd_key) if cwd_key else None
        rel_cwd: str | None = None
        overwrites = {}
        if override_cwd is not None:
            if not isinstance(override_cwd, str) or not override_cwd.strip():
                return _deny("invalid Cwd in run_command")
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
                return _deny(f"run_command Cwd refused: {exc}")
        elif base_dir != work_dir and base_dir.is_relative_to(work_dir):
            rel = base_dir.relative_to(work_dir).as_posix()
            if rel and rel != ".":
                rel_cwd = rel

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
        return _allow(overwrite=overwrites)

    # 5. Default-deny ALL other tools (network, subagents, workflows, swarm, browser, MCP, unknown).
    return _deny(f"tool {tool_name!r} is forbidden in Research Workspace mode")


def run_guard_hook(
    *,
    stdin: IO[str] | None = None,
    stdout: IO[str] | None = None,
    config: GuardConfig | None = None,
) -> int:
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    cfg = config if config is not None else GuardConfig()
    try:
        raw_input = in_stream.read()
        if not raw_input.strip():
            # Still check lineage: genuine non-research sessions return allow; research sessions fail closed!
            session = find_matching_ancestor_session(cfg.storage, start_pid=cfg.start_pid)
            decision = _allow() if session is None else _deny("empty hook payload")
        else:
            try:
                payload = json.loads(raw_input)
            except json.JSONDecodeError as exc:
                session = find_matching_ancestor_session(cfg.storage, start_pid=cfg.start_pid)
                decision = _allow() if session is None else _deny(f"corrupt JSON hook payload: {exc}")
            else:
                decision = evaluate_pretool_hook(payload, config=cfg)
    except Exception as exc:
        decision = _deny(f"guard failed closed: {exc}")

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
