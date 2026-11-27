"""Three-mode `agent-session` router (`canonical-readonly`, `managed-worktree`, `research-workspace`).

Architecture & Trust Boundary (Research Workspace mode):
  - Outer AGY client: trusted client cooperative fence (verified PreToolUse hook in
    `~/.gemini/config/hooks.json`, locked `0400` `--settings`, ephemeral Model-Only
    HTTP CONNECT egress). This does NOT claim full kernel isolation of the outer AGY
    process itself and MUST NOT be extended to untrusted clients.
  - Inner compute execution (`_session-exec` -> `/usr/bin/bwrap`): kernel-isolated
    sandbox (`--unshare-all`, `--unshare-net`, `--tmpfs /`, whitelist mounts).

Session modes are fixed at launch and cannot be upgraded from inside an active
Research Workspace session:
  - `canonical-readonly`: delegates safely to canonical read-only launch
    (`agy-worktree --mode plan --sandbox ...` for AGY, preserving existing contract).
  - `managed-worktree`: verifies linked worktree via `worktree-controller` (refusing
    protected canonical checkouts and non-governed paths) and delegates to
    `worktree-session` + client launcher.
  - `research-workspace`: launches an isolated Research Workspace AGY session with:
      * Mandatory fail-closed preflight verifying AGY version compatibility, active
        `~/.gemini/config/hooks.json` `research-workspace-guard` registration/matcher/
        enabled state, guard executable identity & `--protocol-check`, and clean
        workspace (no `.agents`/`.gemini`/`.git`),
      * Single active research session slot per workspace (`manifest.active_session`),
      * Ephemeral Model-Only HTTP CONNECT proxy (`AGY_MODEL_API_HOSTS` -> `127.0.0.1:7894`),
      * Read-only `0400` `--settings` file inside `<state_root>/sessions/` disabling
        non-workspace access and statusLine commands,
      * Fixed `Path.home() / ".local/bin/agy"` (never honoring `AGY_BIN` env override),
      * Synchronized 2-pipe `PR_SET_PDEATHSIG(SIGKILL)` + PGID trampoline persisting
        the HMAC-signed session binding BEFORE `agy` execs, and waiting for PGID death
        BEFORE tearing down the session record,
      * Honest `CLIENT_UNSUPPORTED_FOR_RESEARCH_LAUNCH` (`status: pending_acceptance`) for
        `codex`/`claude`/`grok`, and hard `CLIENT_FORBIDDEN` for `qoder-cn`.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
from typing import Any

from agent_toolchain import __version__
from agent_toolchain.research_egress import (
    DEFAULT_UPSTREAM_MODEL_PROXY,
    EphemeralModelConnectProxy,
)
from agent_toolchain.research_guard import (
    GUARD_HOOK_PROTOCOL,
    GUARD_HOOK_PROTOCOL_VERSION,
    compute_agy_hook_fingerprint,
    is_safe_owner_and_mode,
)
from agent_toolchain.research_workspace import (
    FORBIDDEN_CLIENTS,
    StorageConfig,
    WorkspaceError,
    bind_workspace_session_client,
    claim_workspace_session,
    current_process_identity,
    find_matching_ancestor_session,
    load_and_verify_workspace,
    process_identity_for_pid,
    release_workspace_session,
    session_settings_path_for_id,
    verify_bwrap,
    verify_workspace_no_customization_dirs,
)

TOOL_VERSION = __version__
SESSION_MODES = ("canonical-readonly", "managed-worktree", "research-workspace")
KNOWN_CLIENTS = ("agy", "codex", "claude", "grok", "qoder-cn")
PENDING_RESEARCH_CLIENTS = frozenset({"codex", "claude", "grok"})
SUPPORTED_AGY_MIN_VERSION = (1, 5, 0)
SUPPORTED_AGY_MAX_EXCLUSIVE = (2, 0, 0)

FORBIDDEN_AGY_RESEARCH_FLAGS = frozenset(
    {
        "--add-dir",
        "--settings",
        "--remote-control",
        "--remote-agent",
        "--dangerously-skip-permissions",
        "--log-file",
        "--continue",
        "-c",
        "--conversation",
        "-r",
        "--resume",
        "--project",
        "--new-project",
        "--sandbox",
    }
)
FORBIDDEN_AGY_SUBCOMMANDS = frozenset(
    {
        "acp",
        "agent",
        "agents",
        "install",
        "mcp",
        "mic-serve",
        "plugin",
        "plugins",
        "remote-control",
        "update",
    }
)
_AGY_VALUE_FLAGS = frozenset(
    {
        "-p",
        "--prompt",
        "-m",
        "--model",
        "--mode",
        "--effort",
        "--permission-mode",
        "--output-format",
        "--input-format",
        "--thinking",
        "--max-turns",
    }
)
FORBIDDEN_CANONICAL_MODE_VALUES = frozenset({"auto", "accept-edits"})
_SEMVER_RE = re.compile(r"\b(\d+)\.(\d+)\.(\d+)\b")
_SHELL_META_RE = re.compile(r"[;&|<>\x60$\n\r\x00]")


def _default_agy_bin() -> Path:
    return Path.home() / ".local" / "bin" / "agy"


def _default_agy_hooks_path() -> Path:
    return Path.home() / ".gemini" / "config" / "hooks.json"


def _default_agy_worktree_bin() -> Path:
    return Path.home() / "bin" / "agy-worktree"


def _default_worktree_session_bin() -> Path:
    return Path.home() / ".local" / "bin" / "worktree-session"


def _default_wc_bin() -> Path:
    return Path.home() / ".local" / "bin" / "worktree-controller"


@dataclass(frozen=True)
class SessionLaunchConfig:
    """Internal launcher configuration (isolated tests may inject binaries/hooks/runners)."""

    storage: StorageConfig = field(default_factory=StorageConfig)
    agy_bin: Path = field(default_factory=_default_agy_bin)
    agy_hooks_path: Path = field(default_factory=_default_agy_hooks_path)
    expected_rw_bin: Path | None = None
    agy_worktree_bin: Path = field(default_factory=_default_agy_worktree_bin)
    worktree_session_bin: Path = field(default_factory=_default_worktree_session_bin)
    wc_bin: Path = field(default_factory=_default_wc_bin)
    upstream_model_proxy: tuple[str, int] = DEFAULT_UPSTREAM_MODEL_PROXY
    start_pid: int | None = None
    expected_exe_realpath: str | None = None
    wc_describe_runner: Callable[[Path], dict[str, Any]] | None = None
    delegated_runner: Callable[[list[str], Path, dict[str, str]], int] | None = None


class SessionError(Exception):
    """Fail-closed session routing error carrying a structured code."""

    def __init__(
        self,
        code: str,
        reason: str,
        *,
        exit_code: int = 2,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.exit_code = exit_code
        self.extra = dict(extra) if extra else {}


def _describe_checkout(path: Path, config: SessionLaunchConfig) -> dict[str, Any]:
    if config.wc_describe_runner is not None:
        return config.wc_describe_runner(path)
    wc = config.wc_bin if config.wc_bin.is_file() else Path(shutil.which("worktree-controller") or "")
    if not wc.is_file():
        raise SessionError("WC_UNAVAILABLE", "worktree-controller executable not found")
    proc = subprocess.run(
        [str(wc), "writer-session", "describe", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SessionError(
            "WC_DESCRIBE_FAILED",
            f"worktree-controller describe failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[:240]}",
        )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise SessionError("WC_DESCRIBE_FAILED", f"invalid JSON from worktree-controller: {exc}") from exc
    decision = payload.get("decision")
    if not isinstance(decision, dict):
        raise SessionError("WC_DESCRIBE_FAILED", "missing decision in worktree-controller describe output")
    return decision


def _ensure_not_upgrading_from_research(config: SessionLaunchConfig) -> None:
    try:
        active = find_matching_ancestor_session(config.storage, start_pid=config.start_pid)
    except WorkspaceError as exc:
        raise SessionError("MODE_UPGRADE_FORBIDDEN", f"session lineage check failed: {exc.reason}") from exc
    if active is not None:
        raise SessionError(
            "MODE_UPGRADE_FORBIDDEN",
            f"cannot switch or launch another session mode from inside active Research Workspace session {active.get('session_id')!r}",
        )


def _validate_client_not_forbidden(client: str) -> None:
    if client in FORBIDDEN_CLIENTS or client not in KNOWN_CLIENTS:
        raise SessionError(
            "CLIENT_FORBIDDEN",
            f"client {client!r} is strictly forbidden by agent-session policy",
        )


def _validate_canonical_client_args(client_args: list[str]) -> None:
    for idx, arg in enumerate(client_args):
        if arg.startswith("--mode="):
            mode_val = arg.split("=", 1)[1].strip()
            if mode_val != "plan":
                raise SessionError(
                    "CANONICAL_WRITE_FORBIDDEN",
                    f"canonical-readonly mode refuses non-plan flag: {arg!r}",
                )
        elif arg == "--mode" and idx + 1 < len(client_args):
            if client_args[idx + 1].strip() != "plan":
                raise SessionError(
                    "CANONICAL_WRITE_FORBIDDEN",
                    f"canonical-readonly mode refuses '--mode {client_args[idx + 1]}'",
                )
        elif arg == "--dangerously-skip-permissions":
            raise SessionError(
                "CANONICAL_WRITE_FORBIDDEN",
                "canonical-readonly mode refuses --dangerously-skip-permissions",
            )


def _launch_canonical_readonly(
    *,
    client: str,
    target_path: Path,
    client_args: list[str],
    config: SessionLaunchConfig,
) -> int:
    resolved = target_path.expanduser().resolve(strict=True)
    if not resolved.is_dir():
        raise SessionError("INVALID_PATH", f"target path must be a directory: {resolved}")
    _validate_canonical_client_args(client_args)
    if client != "agy":
        raise SessionError(
            "CLIENT_UNSUPPORTED_FOR_CANONICAL_LAUNCH",
            f"client {client!r} canonical-readonly launch is not wired in agent-session yet",
            extra={"client": client, "status": "pending_acceptance"},
        )
    launcher = config.agy_worktree_bin
    if not launcher.is_file() or not os.access(launcher, os.X_OK):
        raise SessionError("LAUNCHER_UNAVAILABLE", f"agy-worktree launcher unavailable: {launcher}")

    argv = [str(launcher), "--mode", "plan", "--sandbox", *client_args]
    env = dict(os.environ)
    env.pop("AGENT_SESSION_MODE", None)
    env.pop("RESEARCH_WORKSPACE_ID", None)
    if config.delegated_runner is not None:
        return config.delegated_runner(argv, resolved, env)
    proc = subprocess.run(argv, cwd=str(resolved), env=env, check=False)
    return proc.returncode


def _launch_managed_worktree(
    *,
    client: str,
    target_path: Path,
    session_id: str | None,
    run_id: str | None,
    client_args: list[str],
    config: SessionLaunchConfig,
) -> int:
    resolved = target_path.expanduser().resolve(strict=True)
    if not resolved.is_dir():
        raise SessionError("INVALID_PATH", f"target path must be a directory: {resolved}")

    decision = _describe_checkout(resolved, config)
    code = str(decision.get("code") or "")
    if code == "OUTSIDE_CONTROLLER_GOVERNANCE":
        raise SessionError(
            "NOT_A_MANAGED_WORKTREE",
            f"path is outside Controller governance (use research-workspace mode for non-repo research): {resolved}",
        )
    role = str(decision.get("role") or "")
    repo_path = decision.get("repository_path")
    wt_path = decision.get("worktree_path")
    same_as_canonical = bool(repo_path and wt_path and str(repo_path) == str(wt_path))
    if (
        role in {"canonical", "control-plane"}
        or decision.get("canonical_protected") is True
        or code == "BLOCK_CANONICAL"
        or same_as_canonical
    ):
        raise SessionError(
            "CANONICAL_WRITE_FORBIDDEN",
            f"refusing managed-worktree launch on protected canonical checkout: {resolved}",
        )
    if code != "WRITER_SESSION_DESCRIBED":
        raise SessionError(
            "WORKTREE_NOT_ELIGIBLE",
            f"worktree-controller did not confirm linked worktree eligibility (code={code!r})",
        )

    ws_bin = config.worktree_session_bin
    if not ws_bin.is_file() or not os.access(ws_bin, os.X_OK):
        found_ws = shutil.which("worktree-session")
        if not found_ws:
            raise SessionError("LAUNCHER_UNAVAILABLE", "worktree-session executable not found")
        ws_bin = Path(found_ws)

    sid = session_id or f"agtsess-{secrets.token_hex(6)}"
    if client == "agy":
        if not config.agy_worktree_bin.is_file():
            raise SessionError("LAUNCHER_UNAVAILABLE", f"agy-worktree not found: {config.agy_worktree_bin}")
        client_cmd = [str(config.agy_worktree_bin), *client_args]
    else:
        client_cmd = [client, *client_args]

    argv = [
        str(ws_bin),
        "--path",
        str(resolved),
        "--client-id",
        client,
        "--session-id",
        sid,
    ]
    if run_id:
        argv.extend(["--run-id", run_id])
    argv.extend(["--", *client_cmd])

    env = dict(os.environ)
    env.pop("AGENT_SESSION_MODE", None)
    env.pop("RESEARCH_WORKSPACE_ID", None)
    if config.delegated_runner is not None:
        return config.delegated_runner(argv, resolved, env)
    proc = subprocess.run(argv, cwd=str(resolved), env=env, check=False)
    return proc.returncode


def _validate_research_agy_args(client_args: list[str]) -> None:
    expect_flag_value = False
    first_positional_checked = False
    after_double_dash = False
    for arg in client_args:
        if expect_flag_value:
            expect_flag_value = False
            continue
        if after_double_dash:
            if not first_positional_checked:
                first_positional_checked = True
                if arg in FORBIDDEN_AGY_SUBCOMMANDS:
                    raise SessionError(
                        "RESEARCH_ARG_FORBIDDEN",
                        f"subcommand {arg!r} is forbidden in isolated Research Workspace AGY sessions",
                    )
            continue
        if arg == "--":
            after_double_dash = True
            continue
        if arg.startswith("-"):
            flag = arg.split("=", 1)[0]
            if flag in FORBIDDEN_AGY_RESEARCH_FLAGS:
                raise SessionError(
                    "RESEARCH_ARG_FORBIDDEN",
                    f"flag {flag!r} is forbidden in isolated Research Workspace AGY sessions",
                )
            if "=" not in arg and flag in _AGY_VALUE_FLAGS:
                expect_flag_value = True
            continue
        if not first_positional_checked:
            first_positional_checked = True
            if arg in FORBIDDEN_AGY_SUBCOMMANDS:
                raise SessionError(
                    "RESEARCH_ARG_FORBIDDEN",
                    f"subcommand {arg!r} is forbidden in isolated Research Workspace AGY sessions",
                )


def _clean_probe_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(Path.home()),
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _extract_valid_guard_hook_exe(hooks_data: dict[str, Any]) -> Path:
    entry = hooks_data.get("research-workspace-guard")
    if not isinstance(entry, dict):
        raise SessionError(
            "RESEARCH_HOOK_UNVERIFIED",
            "missing 'research-workspace-guard' entry in AGY hooks.json; fail closed",
        )
    enabled = entry.get("enabled", True)
    if type(enabled) is not bool or not enabled:
        raise SessionError(
            "RESEARCH_HOOK_DISABLED",
            "'research-workspace-guard' is disabled or malformed in AGY hooks.json; fail closed",
        )
    pre_entries = entry.get("PreToolUse")
    if not isinstance(pre_entries, list) or not pre_entries:
        raise SessionError(
            "RESEARCH_HOOK_UNVERIFIED",
            "'research-workspace-guard' has no PreToolUse hook entries; fail closed",
        )

    for item in pre_entries:
        if not isinstance(item, dict):
            continue
        matcher = item.get("matcher")
        if matcher not in ("*", ""):
            continue
        handlers = item.get("hooks")
        if not isinstance(handlers, list):
            continue
        for handler in handlers:
            if not isinstance(handler, dict):
                continue
            htype = handler.get("type", "command")
            if htype != "command":
                continue
            timeout = handler.get("timeout", 30)
            if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
                continue
            cmd = handler.get("command")
            if not isinstance(cmd, str) or not cmd.strip() or _SHELL_META_RE.search(cmd):
                continue
            try:
                tokens = shlex.split(cmd)
            except ValueError:
                continue
            if len(tokens) == 2 and tokens[1] == "guard-hook":
                exe_path = Path(tokens[0])
                if not exe_path.is_absolute():
                    raise SessionError(
                        "RESEARCH_HOOK_UNVERIFIED",
                        f"guard hook command must use an absolute executable path: {tokens[0]!r}",
                    )
                return exe_path

    raise SessionError(
        "RESEARCH_HOOK_UNVERIFIED",
        "no broad PreToolUse matcher ('*'/'') command invoking '<abs-path> guard-hook' found in AGY hooks.json",
    )


def verify_agy_research_preflight(
    config: SessionLaunchConfig,
    *,
    work_dir: Path,
    readonly_dir: Path,
) -> dict[str, Any]:
    """Fail-closed preflight verifying AGY version, live hooks.json, guard identity, and clean workspace."""
    # 1. Verify AGY binary safety and supported SemVer range.
    agy_bin = config.agy_bin
    try:
        agy_real = agy_bin.resolve(strict=True)
        ast = agy_real.stat()
    except OSError as exc:
        raise SessionError("AGY_BIN_UNAVAILABLE", f"AGY binary unavailable at fixed path: {agy_bin}") from exc
    if not stat.S_ISREG(ast.st_mode) or not os.access(agy_real, os.X_OK):
        raise SessionError("AGY_BIN_UNAVAILABLE", f"AGY binary is not executable at fixed path: {agy_bin}")
    if not is_safe_owner_and_mode(ast, allow_root=True):
        raise SessionError("AGY_BIN_UNSAFE", f"AGY binary permissions or owner unsafe: {agy_real}")

    try:
        ver_proc = subprocess.run(
            [str(agy_bin), "--version"],
            capture_output=True,
            text=True,
            env=_clean_probe_env(),
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SessionError("AGY_CLIENT_INCOMPATIBLE", f"failed probing AGY version: {exc}") from exc
    combined_ver = f"{ver_proc.stdout}\n{ver_proc.stderr}".strip()
    ver_match = _SEMVER_RE.search(combined_ver)
    if ver_proc.returncode != 0 or ver_match is None:
        raise SessionError(
            "AGY_CLIENT_INCOMPATIBLE",
            f"could not determine AGY client version (rc={ver_proc.returncode}): {combined_ver[:160]}",
        )
    ver_tuple = (int(ver_match.group(1)), int(ver_match.group(2)), int(ver_match.group(3)))
    if not (SUPPORTED_AGY_MIN_VERSION <= ver_tuple < SUPPORTED_AGY_MAX_EXCLUSIVE):
        raise SessionError(
            "AGY_CLIENT_INCOMPATIBLE",
            f"AGY version {ver_match.group(0)} is outside supported range "
            f"[{'.'.join(map(str, SUPPORTED_AGY_MIN_VERSION))}, {'.'.join(map(str, SUPPORTED_AGY_MAX_EXCLUSIVE))})",
        )

    # 2. Verify AGY hooks.json ownership, permissions, enabled state, broad matcher, and guard executable.
    hooks_path = config.agy_hooks_path
    try:
        hst = hooks_path.lstat()
    except OSError as exc:
        raise SessionError(
            "RESEARCH_HOOK_MISSING",
            f"AGY hooks configuration not found at {hooks_path}; fail closed",
        ) from exc
    if stat.S_ISLNK(hst.st_mode) or not stat.S_ISREG(hst.st_mode):
        raise SessionError(
            "RESEARCH_HOOK_UNVERIFIED",
            f"AGY hooks configuration must be a regular non-symlink file: {hooks_path}",
        )
    if not is_safe_owner_and_mode(hst, allow_root=False) or hst.st_size > 1_048_576:
        raise SessionError(
            "RESEARCH_HOOK_UNVERIFIED",
            f"AGY hooks configuration owner, permissions, or size unsafe: {hooks_path}",
        )
    try:
        hooks_data = json.loads(hooks_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SessionError("RESEARCH_HOOK_UNVERIFIED", f"invalid JSON in {hooks_path}: {exc}") from exc
    if not isinstance(hooks_data, dict):
        raise SessionError("RESEARCH_HOOK_UNVERIFIED", f"AGY hooks configuration must be a JSON object: {hooks_path}")

    hook_exe = _extract_valid_guard_hook_exe(hooks_data)
    try:
        hook_exe_real = hook_exe.resolve(strict=True)
        est = hook_exe_real.stat()
    except OSError as exc:
        raise SessionError(
            "RESEARCH_HOOK_UNVERIFIED",
            f"configured guard hook executable unavailable: {hook_exe}",
        ) from exc
    if not stat.S_ISREG(est.st_mode) or not os.access(hook_exe_real, os.X_OK):
        raise SessionError(
            "RESEARCH_HOOK_UNVERIFIED",
            f"configured guard hook is not an executable regular file: {hook_exe_real}",
        )
    if not is_safe_owner_and_mode(est, allow_root=True):
        raise SessionError(
            "RESEARCH_HOOK_UNVERIFIED",
            f"configured guard hook permissions or owner unsafe: {hook_exe_real}",
        )

    # 3. Verify deployed binary identity when pinned or invoked from an installed bin directory.
    expected_rw_real: Path | None = None
    if config.expected_rw_bin is not None:
        try:
            expected_rw_real = config.expected_rw_bin.resolve(strict=True)
        except OSError as exc:
            raise SessionError(
                "RESEARCH_HOOK_IDENTITY_MISMATCH",
                f"expected research-workspace binary unavailable: {config.expected_rw_bin}",
            ) from exc
    elif sys.argv and Path(sys.argv[0]).name == "agent-session":
        with suppress(OSError):
            self_real = Path(sys.argv[0]).resolve(strict=True)
            sibling = self_real.parent / "research-workspace"
            if self_real.parent.name == "bin" and sibling.is_file():
                expected_rw_real = sibling.resolve(strict=True)
    if expected_rw_real is not None and hook_exe_real != expected_rw_real:
        raise SessionError(
            "RESEARCH_HOOK_IDENTITY_MISMATCH",
            f"AGY hook executable ({hook_exe_real}) does not match active deployment ({expected_rw_real})",
        )

    # 4. Run live `--protocol-check` on the configured hook executable.
    try:
        proto_proc = subprocess.run(
            [str(hook_exe), "guard-hook", "--protocol-check"],
            capture_output=True,
            text=True,
            env=_clean_probe_env(),
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SessionError("RESEARCH_HOOK_PROTOCOL_MISMATCH", f"guard-hook protocol check failed: {exc}") from exc
    if proto_proc.returncode != 0:
        raise SessionError(
            "RESEARCH_HOOK_PROTOCOL_MISMATCH",
            f"guard-hook --protocol-check failed (rc={proto_proc.returncode}): "
            f"{(proto_proc.stderr or proto_proc.stdout).strip()[:200]}",
        )
    try:
        proto = json.loads(proto_proc.stdout)
    except json.JSONDecodeError as exc:
        raise SessionError(
            "RESEARCH_HOOK_PROTOCOL_MISMATCH",
            f"guard-hook --protocol-check returned invalid JSON: {exc}",
        ) from exc
    if (
        not isinstance(proto, dict)
        or proto.get("ok") is not True
        or proto.get("contract") != GUARD_HOOK_PROTOCOL
        or proto.get("protocol_version") != GUARD_HOOK_PROTOCOL_VERSION
        or proto.get("tool_version") != TOOL_VERSION
    ):
        raise SessionError(
            "RESEARCH_HOOK_PROTOCOL_MISMATCH",
            f"guard-hook protocol/version mismatch (expected {GUARD_HOOK_PROTOCOL} v{GUARD_HOOK_PROTOCOL_VERSION} "
            f"tool {TOOL_VERSION}, got {proto!r})",
        )

    # 5. Verify workspace contains no pre-existing customization or Git dirs (.agents/.gemini/.git).
    try:
        verify_workspace_no_customization_dirs(work_dir, readonly_dir)
        hook_fingerprint = compute_agy_hook_fingerprint(hooks_path, hook_exe_real)
    except (WorkspaceError, ValueError) as exc:
        code = exc.code if isinstance(exc, WorkspaceError) else "RESEARCH_HOOK_UNVERIFIED"
        reason = exc.reason if isinstance(exc, WorkspaceError) else str(exc)
        raise SessionError(code, reason) from exc

    return {
        "agy_version": ver_match.group(0),
        "agy_realpath": str(agy_real),
        "hook_exe_realpath": str(hook_exe_real),
        "hook_fingerprint": hook_fingerprint,
        "hooks_path": str(hooks_path),
    }


def _write_locked_settings_file(settings_path: Path) -> None:
    settings_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(settings_path.parent, 0o700)
    payload = json.dumps(
        {"allowNonWorkspaceAccess": False, "statusLine": {"enabled": False}},
        indent=2,
        sort_keys=True,
    ) + "\n"
    if settings_path.exists() or settings_path.is_symlink():
        with suppress(OSError):
            if not settings_path.is_symlink():
                os.chmod(settings_path, 0o600)
            settings_path.unlink(missing_ok=True)
    old_umask = os.umask(0o077)
    try:
        fd = os.open(
            settings_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            0o400,
        )
    finally:
        os.umask(old_umask)
    try:
        os.write(fd, payload.encode("utf-8"))
        os.fsync(fd)
        os.fchmod(fd, 0o400)
    finally:
        os.close(fd)


def _terminate_process_group_until_dead(proc: subprocess.Popen[bytes]) -> int:
    """Terminate the child AGY process group and wait until confirmed dead before tearing down session state."""
    if proc.poll() is not None:
        return proc.returncode
    with suppress(OSError):
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        return proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        with suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        with suppress(OSError):
            proc.kill()
        return proc.wait()


def _launch_research_workspace(
    *,
    client: str,
    workspace_id: str | None,
    session_id: str | None,
    client_args: list[str],
    config: SessionLaunchConfig,
) -> int:
    if client in PENDING_RESEARCH_CLIENTS:
        raise SessionError(
            "CLIENT_UNSUPPORTED_FOR_RESEARCH_LAUNCH",
            f"client {client!r} outer Research Workspace launch is pending acceptance; only 'agy' is supported",
            extra={"client": client, "status": "pending_acceptance"},
        )
    if not workspace_id:
        raise SessionError("MISSING_WORKSPACE_ID", "--workspace-id is required for research-workspace mode")
    _validate_research_agy_args(client_args)

    # Pre-verify workspace HMAC authority, readonly snapshot, non-archived state, and /usr/bin/bwrap.
    try:
        record, _key, _mp, _ap, _lp = load_and_verify_workspace(
            config.storage, workspace_id, verify_readonly_snapshot=True
        )
        if record["state"] == "ARCHIVED":
            raise SessionError("WORKSPACE_ARCHIVED", f"workspace {workspace_id!r} is ARCHIVED")
        verify_bwrap(config.storage)
    except WorkspaceError as exc:
        raise SessionError(exc.code, exc.reason, exit_code=exc.exit_code) from exc

    work_dir = Path(record["work_dir"]).resolve(strict=True)
    readonly_dir = Path(record["readonly_dir"]).resolve(strict=True)

    # Mandatory fail-closed AGY hook, protocol, binary identity, and client version preflight.
    preflight = verify_agy_research_preflight(config, work_dir=work_dir, readonly_dir=readonly_dir)
    agy_realpath = config.expected_exe_realpath or preflight["agy_realpath"]

    sid = session_id or f"rws-agy-{secrets.token_hex(8)}"
    try:
        settings_path = session_settings_path_for_id(config.storage.state_root, sid)
        claim_workspace_session(
            config.storage,
            workspace_id,
            session_id=sid,
            client_id="agy",
            launcher_process=current_process_identity(),
            settings_path=str(settings_path),
            hook_fingerprint=preflight["hook_fingerprint"],
            hook_exe_realpath=preflight["hook_exe_realpath"],
        )
    except WorkspaceError as exc:
        raise SessionError(exc.code, exc.reason, exit_code=exc.exit_code) from exc

    model_proxy: EphemeralModelConnectProxy | None = None
    proc: subprocess.Popen[bytes] | None = None
    exit_code: int | None = None
    in_main_thread = threading.current_thread() is threading.main_thread()
    prev_sigterm = signal.getsignal(signal.SIGTERM) if in_main_thread else None
    prev_sigint = signal.getsignal(signal.SIGINT) if in_main_thread else None
    try:
        _write_locked_settings_file(settings_path)
        model_proxy = EphemeralModelConnectProxy(upstream_proxy=config.upstream_model_proxy)
        model_proxy.start()
        proxy_url = model_proxy.proxy_url

        child_env = dict(os.environ)
        for drop_key in (
            "AGY_BIN",
            "GEMINI_HOME",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "XDG_DATA_HOME",
            "CONTROLLER_WRITER_MODE",
            "CONTROLLER_WRITER_CONTEXT",
            "AGENT_SESSION_MODE",
            "RESEARCH_WORKSPACE_ID",
            "RESEARCH_WS_STATE_DIR",
            "RESEARCH_WS_DATA_DIR",
            "RESEARCH_WS_BWRAP_BIN",
        ):
            child_env.pop(drop_key, None)
        child_env.update(
            {
                "HOME": str(Path.home()),
                "HTTP_PROXY": proxy_url,
                "HTTPS_PROXY": proxy_url,
                "ALL_PROXY": proxy_url,
                "http_proxy": proxy_url,
                "https_proxy": proxy_url,
                "all_proxy": proxy_url,
                "NO_PROXY": "localhost,127.0.0.1,::1",
                "no_proxy": "localhost,127.0.0.1,::1",
            }
        )

        # Do NOT pass AGY's built-in `--sandbox` in research-workspace mode: AGY's Landlock
        # terminal sandbox would block the rewritten `research-workspace _session-exec`
        # command from reading `<state_root>/.authority.key`, calling WC `host-execution`,
        # and spawning `/usr/bin/bwrap --unshare-all --unshare-net --tmpfs /`.
        agy_argv = [
            str(config.agy_bin),
            "--settings",
            str(settings_path),
            *client_args,
        ]

        # Synchronized 2-pipe PR_SET_PDEATHSIG(SIGKILL) + PGID trampoline:
        # 1) Child installs PR_SET_PDEATHSIG(SIGKILL) & verifies parent PID -> signals ready.
        # 2) Parent binds manifest.active_session + signed session record -> signals go.
        # 3) Child execs AGY; if parent is SIGKILLed at any time, kernel kills AGY immediately.
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        os.set_inheritable(ready_r, False)
        os.set_inheritable(ready_w, True)
        os.set_inheritable(go_r, True)
        os.set_inheritable(go_w, False)
        trampoline = (
            "import ctypes, json, os, signal, sys\n"
            "ready_w = int(sys.argv[1])\n"
            "go_r = int(sys.argv[2])\n"
            "expected_ppid = int(sys.argv[3])\n"
            "argv = json.loads(sys.argv[4])\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:\n"
            "    raise SystemExit(124)\n"
            "if os.getppid() != expected_ppid:\n"
            "    raise SystemExit(125)\n"
            "os.write(ready_w, b'R')\n"
            "os.close(ready_w)\n"
            "token = os.read(go_r, 1)\n"
            "os.close(go_r)\n"
            "if token != b'G':\n"
            "    raise SystemExit(125)\n"
            "os.execv(argv[0], argv)\n"
        )
        try:
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    trampoline,
                    str(ready_w),
                    str(go_r),
                    str(os.getpid()),
                    json.dumps(agy_argv),
                ],
                cwd=str(work_dir),
                env=child_env,
                pass_fds=(ready_w, go_r),
                start_new_session=True,
            )
        finally:
            with suppress(OSError):
                os.close(ready_w)
            with suppress(OSError):
                os.close(go_r)

        try:
            ready_tok = os.read(ready_r, 1)
            if ready_tok != b"R":
                raise SessionError("SESSION_BIND_FAILED", "child trampoline failed before PR_SET_PDEATHSIG ready")
            proc_ident = process_identity_for_pid(proc.pid)
            if proc_ident is None:
                raise SessionError("SESSION_BIND_FAILED", "failed reading child /proc identity")
            bind_workspace_session_client(
                config.storage,
                workspace_id,
                session_id=sid,
                client_process=proc_ident,
                exe_realpath=agy_realpath,
            )
            os.write(go_w, b"G")
        except Exception:
            with suppress(OSError):
                os.write(go_w, b"X")
            _terminate_process_group_until_dead(proc)
            raise
        finally:
            with suppress(OSError):
                os.close(ready_r)
            with suppress(OSError):
                os.close(go_w)

        def _forward_signal(signum: int, _frame: Any) -> None:
            if proc is not None and proc.poll() is None:
                with suppress(OSError):
                    os.killpg(proc.pid, signum)

        if in_main_thread:
            signal.signal(signal.SIGTERM, _forward_signal)
            signal.signal(signal.SIGINT, _forward_signal)
        exit_code = proc.wait()
        return exit_code
    finally:
        if in_main_thread:
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
            if prev_sigint is not None:
                signal.signal(signal.SIGINT, prev_sigint)
        if proc is not None and proc.poll() is None:
            exit_code = _terminate_process_group_until_dead(proc)
        # Release active_session + remove session/settings files ONLY AFTER child PGID is confirmed dead.
        release_workspace_session(
            config.storage,
            workspace_id,
            session_id=sid,
            exit_code=exit_code,
        )
        if model_proxy is not None:
            model_proxy.stop()


def run_session(
    *,
    mode: str,
    client: str = "agy",
    path: Path | None = None,
    workspace_id: str | None = None,
    session_id: str | None = None,
    run_id: str | None = None,
    client_args: list[str] | None = None,
    config: SessionLaunchConfig | None = None,
) -> int:
    cfg = config if config is not None else SessionLaunchConfig()
    _ensure_not_upgrading_from_research(cfg)
    _validate_client_not_forbidden(client)
    extra_args = list(client_args or [])
    if extra_args[:1] == ["--"]:
        extra_args = extra_args[1:]

    if mode == "canonical-readonly":
        return _launch_canonical_readonly(
            client=client,
            target_path=path or Path.cwd(),
            client_args=extra_args,
            config=cfg,
        )
    if mode == "managed-worktree":
        return _launch_managed_worktree(
            client=client,
            target_path=path or Path.cwd(),
            session_id=session_id,
            run_id=run_id,
            client_args=extra_args,
            config=cfg,
        )
    if mode == "research-workspace":
        return _launch_research_workspace(
            client=client,
            workspace_id=workspace_id,
            session_id=session_id,
            client_args=extra_args,
            config=cfg,
        )
    raise SessionError("INVALID_MODE", f"unsupported mode: {mode!r}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-session", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"agent-session {TOOL_VERSION}")
    parser.add_argument("--mode", required=True, choices=SESSION_MODES)
    parser.add_argument("--client", default="agy")
    parser.add_argument("--path", type=Path, default=None)
    parser.add_argument("--workspace-id", default=None)
    parser.add_argument("--session-id", default=None)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("client_args", nargs=argparse.REMAINDER)
    return parser


def main(argv: list[str] | None = None, *, _config: SessionLaunchConfig | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run_session(
            mode=args.mode,
            client=args.client,
            path=args.path,
            workspace_id=args.workspace_id,
            session_id=args.session_id,
            run_id=args.run_id,
            client_args=list(args.client_args),
            config=_config,
        )
    except SessionError as exc:
        err_payload = {"ok": False, "code": exc.code, "reason": exc.reason, **exc.extra}
        print(json.dumps(err_payload, ensure_ascii=False, sort_keys=True), file=sys.stderr)
        return exc.exit_code


__all__ = [
    "FORBIDDEN_AGY_RESEARCH_FLAGS",
    "FORBIDDEN_AGY_SUBCOMMANDS",
    "KNOWN_CLIENTS",
    "PENDING_RESEARCH_CLIENTS",
    "SESSION_MODES",
    "SUPPORTED_AGY_MAX_EXCLUSIVE",
    "SUPPORTED_AGY_MIN_VERSION",
    "TOOL_VERSION",
    "SessionError",
    "SessionLaunchConfig",
    "build_parser",
    "main",
    "run_session",
    "verify_agy_research_preflight",
]

if __name__ == "__main__":
    raise SystemExit(main())
