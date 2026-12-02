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

from agent_toolchain import __version__, drive_fetch
from agent_toolchain import artifact_delivery as delivery
from agent_toolchain import client_adapters as adapters
from agent_toolchain.research_egress import (
    DEFAULT_UPSTREAM_MODEL_PROXY,
    EphemeralModelConnectProxy,
)
from agent_toolchain.research_guard import (
    GUARD_HOOK_PROTOCOL,
    GUARD_HOOK_PROTOCOL_VERSION,
    _validate_outbox_safe_for_canonical,
    compute_agy_hook_fingerprint,
    is_safe_owner_and_mode,
)
from agent_toolchain.research_workspace import (
    CANONICAL_SETTINGS_PREFIX,
    FORBIDDEN_CLIENTS,
    StorageConfig,
    WorkspaceError,
    _file_lock,
    _read_json_safe,
    bind_workspace_session_client,
    claim_workspace_session,
    current_process_identity,
    ensure_authority_key,
    find_matching_ancestor_session,
    is_process_identity_alive,
    load_and_verify_workspace,
    process_identity_for_pid,
    release_workspace_session,
    remove_session_record,
    session_settings_path_for_id,
    verify_bwrap,
    verify_workspace_no_customization_dirs,
    write_session_record,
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
        "--print",
        "--print-timeout",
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


def _default_qp_nexus_bin() -> Path:
    return Path.home() / ".local" / "bin" / "qp-nexus"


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
    qp_nexus_bin: Path = field(default_factory=_default_qp_nexus_bin)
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
        active_mode = str(active.get("session_mode") or "research-workspace")
        raise SessionError(
            "MODE_UPGRADE_FORBIDDEN",
            f"cannot switch or launch another session mode from inside active {active_mode!r} session {active.get('session_id')!r}",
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
        gov_root = Path(os.environ.get("AGENT_TOOLCHAIN_GOVERNANCE_DIR") or (Path.home() / ".local/state/agent-toolchain/governance/v1"))
        matrix = adapters.build_seven_capability_client_matrix(gov_root)
        c_status = (
            (matrix.get(client) or {})
            .get("capabilities", {})
            .get("canonical_readonly", {})
            .get("verification_status")
        )
        if c_status != "e2e_verified" and not getattr(config, "allow_pending_client_launch", False):
            raise SessionError(
                "CLIENT_UNSUPPORTED_FOR_CANONICAL_LAUNCH",
                f"client {client!r} canonical-readonly launch is pending acceptance; adapter code is implemented and awaits real-client L4 verification",
                extra={"client": client, "status": "pending_acceptance", "adapter_implemented": True},
            )
        sid_c = f"crs-{client}-{secrets.token_hex(8)}"
        plan = adapters.build_client_launch_plan(
            client_id=client,
            session_mode="canonical-readonly",
            session_id=sid_c,
            state_root=config.storage.state_root,
            working_dir=resolved,
            guard_hook_bin=config.expected_rw_bin,
            additional_read_dirs=(),
            client_args=client_args,
        )
        try:
            if config.delegated_runner is not None:
                return config.delegated_runner(plan.argv, resolved, plan.env)
            proc_c = subprocess.run(plan.argv, cwd=str(resolved), env=plan.env, check=False)
            return proc_c.returncode
        finally:
            if plan.settings_path is not None:
                adapters.cleanup_session_settings_file(plan.settings_path)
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
    continuation_brief_path: Path | None = None,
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
    # Always pass an explicit non-empty run_id so Controller writer leases satisfy
    # Nexus coordination `authenticate()` (`holder.run_id` required).
    rid = run_id or f"agtrun-{secrets.token_hex(6)}"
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
        "--run-id",
        rid,
        "--",
        *client_cmd,
    ]

    env = dict(os.environ)
    env.pop("AGENT_SESSION_MODE", None)
    env.pop("RESEARCH_WORKSPACE_ID", None)
    if continuation_brief_path is not None:
        env["AGENT_SESSION_CONTINUATION_BRIEF"] = str(continuation_brief_path)
    else:
        env.pop("AGENT_SESSION_CONTINUATION_BRIEF", None)
    if config.delegated_runner is not None:
        return config.delegated_runner(argv, resolved, env)
    proc = subprocess.run(argv, cwd=str(resolved), env=env, check=False)
    return proc.returncode


def probe_coordination_live(
    *,
    path: Path | None = None,
    state_dir: Path | None = None,
    vault_dir: Path | None = None,
    catalog_ref: str | None = None,
    config: SessionLaunchConfig | None = None,
) -> dict[str, Any]:
    """Run live Nexus `provider-probe` inside the current process tree without forging identity."""
    scfg = config if config is not None else SessionLaunchConfig()
    target = (path or Path.cwd()).expanduser().resolve(strict=True)
    if not target.is_dir():
        raise SessionError("INVALID_PATH", f"coordination probe target must be a directory: {target}")

    nexus_bin = scfg.qp_nexus_bin
    if not nexus_bin.is_file() or not os.access(nexus_bin, os.X_OK):
        found = shutil.which("qp-nexus")
        if not found:
            raise SessionError("QP_NEXUS_UNAVAILABLE", "qp-nexus executable not found")
        nexus_bin = Path(found)

    argv = [str(nexus_bin), "coordination", "--repo", str(target)]
    if state_dir is not None:
        argv.extend(["--state", str(state_dir.expanduser().resolve(strict=False))])
    if vault_dir is not None:
        argv.extend(["--vault", str(vault_dir.expanduser().resolve(strict=False))])
    if catalog_ref:
        argv.extend(["--catalog-ref", catalog_ref])
    argv.append("provider-probe")

    proc = subprocess.run(argv, cwd=str(target), capture_output=True, text=True, check=False)
    raw_out = (proc.stdout or "").strip()
    raw_err = (proc.stderr or "").strip()
    try:
        parsed = json.loads(raw_out) if raw_out else {}
    except json.JSONDecodeError:
        parsed = {"raw_stdout": raw_out[:400]}

    hosted_env_present = bool(
        os.environ.get("CONTROLLER_WRITER_MODE") or os.environ.get("CONTROLLER_WRITER_CONTEXT")
    )
    if proc.returncode == 0 and isinstance(parsed, dict) and isinstance(parsed.get("author"), dict):
        author = parsed["author"]
        return {
            "ok": True,
            "command": "coordination.probe",
            "live_probe_executed": True,
            "authenticated": True,
            "write_enabled": bool(parsed.get("write_enabled")),
            "hosted_env_present": hosted_env_present,
            "provider": author.get("provider"),
            "authentication": author.get("authentication"),
            "owner": author.get("owner"),
            "authority_key": author.get("authority_key"),
            "task_key": author.get("task_key"),
            "allocation_id": author.get("allocation_id"),
            "lease_id": author.get("lease_id"),
            "holder": author.get("holder"),
            "agent_process": author.get("agent_process"),
            "addresses": author.get("addresses"),
            "raw_probe": parsed,
        }

    err_code = str(parsed.get("error") or "") if isinstance(parsed, dict) else ""
    is_canonical = False
    try:
        desc = _describe_checkout(target, scfg)
        dcode = str(desc.get("code") or "")
        role = str(desc.get("role") or "")
        repo_p = desc.get("repository_path")
        wt_p = desc.get("worktree_path")
        same_can = bool(repo_p and wt_p and str(repo_p) == str(wt_p))
        is_canonical = bool(
            role in {"canonical", "control-plane"}
            or desc.get("canonical_protected") is True
            or dcode == "BLOCK_CANONICAL"
            or same_can
        )
    except (SessionError, OSError):
        is_canonical = False

    if is_canonical:
        remediation = (
            f"Target path {target} is a protected canonical checkout and cannot be launched in managed-worktree mode. "
            f"Inspect existing allocations via `worktree-controller status --repo {target} --json` or acquire a linked "
            f"worktree via `worktree-controller acquire --help`, then launch `agent-session --mode managed-worktree "
            f"--path <linked-worktree> --client agy -- <client-args>`."
        )
    else:
        remediation = (
            f"Launch the entire client session inside the verified managed topology: "
            f"agent-session --mode managed-worktree --path {target} --client agy -- <client-args>"
        )
    return {
        "ok": False,
        "command": "coordination.probe",
        "live_probe_executed": True,
        "authenticated": False,
        "write_enabled": False,
        "hosted_env_present": hosted_env_present,
        "target_is_canonical": is_canonical,
        "exit_code": proc.returncode,
        "error": err_code or raw_err[:240] or "provider_probe_failed",
        "raw_probe": parsed,
        "remediation": remediation,
    }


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
    work_dir: Path | None = None,
    readonly_dir: Path | None = None,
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
        if work_dir is not None and readonly_dir is not None:
            verify_workspace_no_customization_dirs(work_dir, readonly_dir)
        elif work_dir is not None:
            verify_workspace_no_customization_dirs(work_dir, work_dir)
        elif readonly_dir is not None:
            verify_workspace_no_customization_dirs(readonly_dir, readonly_dir)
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
    old_umask = os.umask(0o077)
    try:
        settings_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    finally:
        os.umask(old_umask)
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
        gov_root = Path(os.environ.get("AGENT_TOOLCHAIN_GOVERNANCE_DIR") or (Path.home() / ".local/state/agent-toolchain/governance/v1"))
        matrix = adapters.build_seven_capability_client_matrix(gov_root)
        c_status = (
            (matrix.get(client) or {})
            .get("capabilities", {})
            .get("research_workspace", {})
            .get("verification_status")
        )
        if c_status != "e2e_verified" and not getattr(config, "allow_pending_client_launch", False):
            raise SessionError(
                "CLIENT_UNSUPPORTED_FOR_RESEARCH_LAUNCH",
                f"client {client!r} outer Research Workspace launch is pending acceptance; only 'agy' is enabled by default",
                extra={"client": client, "status": "pending_acceptance", "adapter_implemented": True},
            )
        from agent_toolchain.research_workspace import launch_workspace_client_session

        try:
            return launch_workspace_client_session(
                config.storage,
                workspace_id or "",
                client_id=client,
                session_id=session_id,
                client_args=client_args,
                guard_hook_bin=config.expected_rw_bin,
            )
        except WorkspaceError as exc:
            raise SessionError(exc.code, exc.reason, exit_code=exc.exit_code) from exc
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
            "--add-dir", str(drive_fetch.prepare_inbox(sid)),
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


def _launch_governed_canonical_readonly(
    *,
    client: str,
    target_path: Path,
    outbox_dir: Path | None,
    task_id: str | None,
    session_id: str | None,
    client_args: list[str],
    config: SessionLaunchConfig,
    repo_subpath: str = "",
    compute_sandbox: bool = False,
) -> int:
    """Launch a guarded Canonical Read-only AGY session with /proc-lineage HMAC session binding."""
    resolved = target_path.expanduser().resolve(strict=True)
    if not resolved.is_dir():
        raise SessionError("INVALID_PATH", f"target path must be a directory: {resolved}")
    norm_subpath = repo_subpath.strip().strip("/")
    launch_cwd = resolved
    if norm_subpath:
        if any(ch in norm_subpath for ch in ("\x00", "\r", "\n")) or any(
            p in {"", ".", "..", ".git"} for p in norm_subpath.split("/")
        ):
            raise SessionError("INVALID_PATH", f"invalid repo_subpath for canonical-readonly: {repo_subpath!r}")
        cur_sub = resolved
        for part in norm_subpath.split("/"):
            cur_sub = cur_sub / part
            try:
                cst = cur_sub.lstat()
            except OSError as exc:
                raise SessionError("INVALID_PATH", f"repo_subpath not found: {norm_subpath!r}") from exc
            if stat.S_ISLNK(cst.st_mode):
                raise SessionError("INVALID_PATH", f"symlink refused in repo_subpath: {norm_subpath!r}")
        sub_res = cur_sub.resolve(strict=True)
        if sub_res != resolved and not sub_res.is_relative_to(resolved):
            raise SessionError("INVALID_PATH", f"repo_subpath escapes canonical checkout: {norm_subpath!r}")
        if sub_res.is_dir():
            launch_cwd = sub_res
    if client != "agy":
        gov_root = Path(os.environ.get("AGENT_TOOLCHAIN_GOVERNANCE_DIR") or (Path.home() / ".local/state/agent-toolchain/governance/v1"))
        matrix = adapters.build_seven_capability_client_matrix(gov_root)
        c_status = (
            (matrix.get(client) or {})
            .get("capabilities", {})
            .get("canonical_readonly", {})
            .get("verification_status")
        )
        if c_status != "e2e_verified" and not getattr(config, "allow_pending_client_launch", False):
            raise SessionError(
                "CLIENT_UNSUPPORTED_FOR_CANONICAL_LAUNCH",
                f"client {client!r} canonical-readonly launch is pending acceptance; adapter code is implemented and awaits real-client L4 verification",
                extra={"client": client, "status": "pending_acceptance", "adapter_implemented": True},
            )
        resolved_outbox_pending: Path | None = None
        if outbox_dir is not None:
            try:
                resolved_outbox_pending = _validate_outbox_safe_for_canonical(
                    outbox_dir,
                    resolved,
                    (config.storage.state_root,),
                )
            except (OSError, ValueError, WorkspaceError) as exc:
                reason = exc.reason if isinstance(exc, WorkspaceError) else str(exc)
                raise SessionError("OUTBOX_UNSAFE", f"unsafe canonical-readonly outbox_dir: {reason}") from exc
        sid_c = session_id or f"crs-{client}-{secrets.token_hex(8)}"
        plan = adapters.build_client_launch_plan(
            client_id=client,
            session_mode="canonical-readonly",
            session_id=sid_c,
            state_root=config.storage.state_root,
            working_dir=launch_cwd,
            guard_hook_bin=config.expected_rw_bin,
            additional_read_dirs=tuple(path for path in (resolved_outbox_pending, drive_fetch.prepare_inbox(sid_c)) if path is not None),
            client_args=client_args,
        )
        try:
            if config.delegated_runner is not None:
                return config.delegated_runner(plan.argv, launch_cwd, plan.env)
            proc_c = subprocess.run(plan.argv, cwd=str(launch_cwd), env=plan.env, check=False)
            return proc_c.returncode
        finally:
            if plan.settings_path is not None:
                adapters.cleanup_session_settings_file(plan.settings_path)
    _validate_canonical_client_args(client_args)
    _validate_research_agy_args(client_args)

    resolved_outbox: Path | None = None
    if outbox_dir is not None:
        try:
            resolved_outbox = _validate_outbox_safe_for_canonical(
                outbox_dir,
                resolved,
                (config.storage.state_root,),
            )
        except (OSError, ValueError, WorkspaceError) as exc:
            reason = exc.reason if isinstance(exc, WorkspaceError) else str(exc)
            raise SessionError("OUTBOX_UNSAFE", f"unsafe canonical-readonly outbox_dir: {reason}") from exc

    # Mandatory fail-closed AGY hook, protocol, binary identity, and client version preflight.
    preflight = verify_agy_research_preflight(
        config,
        work_dir=resolved_outbox,
        readonly_dir=resolved_outbox,
    )
    agy_realpath = config.expected_exe_realpath or preflight["agy_realpath"]

    sid = session_id or f"crs-agy-{secrets.token_hex(8)}"
    try:
        ensure_authority_key(config.storage.state_root)
        settings_path = session_settings_path_for_id(
            config.storage.state_root, sid, prefix=CANONICAL_SETTINGS_PREFIX
        )
    except WorkspaceError as exc:
        raise SessionError(exc.code, exc.reason, exit_code=exc.exit_code) from exc

    sessions_lock = config.storage.state_root / "sessions" / "sessions.lock"
    session_file_path = config.storage.state_root / "sessions" / f"{sid}.json"
    with _file_lock(sessions_lock):
        if session_file_path.exists() and not session_file_path.is_symlink():
            try:
                existing_sess = _read_json_safe(session_file_path)
            except WorkspaceError:
                existing_sess = {}
            if is_process_identity_alive(
                {
                    "pid": existing_sess.get("pid"),
                    "boot_id": existing_sess.get("boot_id"),
                    "start_ticks": existing_sess.get("start_ticks"),
                }
            ):
                raise SessionError(
                    "SESSION_ACTIVE_CONFLICT",
                    f"session_id {sid!r} is already bound to live PID {existing_sess.get('pid')}",
                )

    model_proxy: EphemeralModelConnectProxy | None = None
    proc: subprocess.Popen[bytes] | None = None
    bound_proc_ident: dict[str, Any] | None = None
    wrote_settings = False
    in_main_thread = threading.current_thread() is threading.main_thread()
    prev_sigterm = signal.getsignal(signal.SIGTERM) if in_main_thread else None
    prev_sigint = signal.getsignal(signal.SIGINT) if in_main_thread else None

    def _has_live_session_record() -> dict[str, Any] | None:
        if not (session_file_path.exists() and not session_file_path.is_symlink()):
            return None
        try:
            existing = _read_json_safe(session_file_path)
        except WorkspaceError:
            return None
        if is_process_identity_alive(
            {
                "pid": existing.get("pid"),
                "boot_id": existing.get("boot_id"),
                "start_ticks": existing.get("start_ticks"),
            }
        ):
            return existing
        return None

    try:
        with _file_lock(sessions_lock):
            live_existing = _has_live_session_record()
            if live_existing is not None:
                raise SessionError(
                    "SESSION_ACTIVE_CONFLICT",
                    f"session_id {sid!r} is already bound to live PID {live_existing.get('pid')}",
                )
            _write_locked_settings_file(settings_path)
            wrote_settings = True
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

        agy_argv = [
            str(config.agy_bin),
            "--settings",
            str(settings_path),
        ]
        agy_argv.extend(["--add-dir", str(drive_fetch.prepare_inbox(sid))])
        if resolved_outbox is not None:
            agy_argv.extend(["--add-dir", str(resolved_outbox)])
        agy_argv.extend(client_args)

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
                cwd=str(launch_cwd),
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
            with _file_lock(sessions_lock):
                live_race = _has_live_session_record()
                if live_race is not None:
                    raise SessionError(
                        "SESSION_ACTIVE_CONFLICT",
                        f"session_id {sid!r} is already bound to live PID {live_race.get('pid')}",
                    )
                write_session_record(
                    config.storage,
                    {
                        "session_id": sid,
                        "session_mode": "canonical-readonly",
                        "task_id": task_id,
                        "client_id": "agy",
                        "pid": proc_ident["pid"],
                        "boot_id": proc_ident["boot_id"],
                        "start_ticks": proc_ident["start_ticks"],
                        "exe_realpath": agy_realpath,
                        "canonical_root": str(resolved),
                        "repo_subpath": norm_subpath,
                        "outbox_dir": str(resolved_outbox) if resolved_outbox is not None else None,
                        "compute_boundary": "inner-bwrap-v2" if (compute_sandbox and resolved_outbox is not None) else "strict-command-allowlist",
                        "outer_client_kernel_isolated": False,
                        "settings_path": str(settings_path),
                        "hook_fingerprint": preflight["hook_fingerprint"],
                        "hook_exe_realpath": preflight["hook_exe_realpath"],
                    },
                )
                bound_proc_ident = proc_ident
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
        return proc.wait()
    finally:
        if in_main_thread:
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
            if prev_sigint is not None:
                signal.signal(signal.SIGINT, prev_sigint)
        if proc is not None and proc.poll() is None:
            _terminate_process_group_until_dead(proc)
        with _file_lock(sessions_lock):
            if bound_proc_ident is not None:
                should_remove = False
                if session_file_path.exists() and not session_file_path.is_symlink():
                    try:
                        cur_rec = _read_json_safe(session_file_path)
                        should_remove = (
                            cur_rec.get("pid") == bound_proc_ident["pid"]
                            and cur_rec.get("boot_id") == bound_proc_ident["boot_id"]
                            and cur_rec.get("start_ticks") == bound_proc_ident["start_ticks"]
                        )
                    except WorkspaceError:
                        should_remove = False
                if should_remove:
                    remove_session_record(config.storage, sid)
            elif wrote_settings and _has_live_session_record() is None:
                with suppress(OSError):
                    if settings_path.exists() and not settings_path.is_symlink():
                        os.chmod(settings_path, 0o600)
                        settings_path.unlink(missing_ok=True)
        if model_proxy is not None:
            model_proxy.stop()


def launch_admitted_task(
    *,
    task_id: str,
    client_args: list[str] | None = None,
    deliver_source: str | None = None,
    deliver_destination: str | None = None,
    dry_run_delivery: bool = False,
    session_config: SessionLaunchConfig | None = None,
    gov_config: delivery.GovernanceConfig | None = None,
) -> tuple[int, dict[str, Any] | None]:
    """Launch an HMAC-verified admitted task in its fixed mode, with optional host-side post-session delivery."""
    scfg = session_config if session_config is not None else SessionLaunchConfig()
    gcfg = gov_config if gov_config is not None else delivery.GovernanceConfig(storage=scfg.storage)
    _ensure_not_upgrading_from_research(scfg)

    task = delivery.load_and_verify_task(gcfg, task_id)
    if task.get("state") == "HANDED_OFF":
        raise SessionError(
            "TASK_HANDED_OFF",
            f"task {task_id!r} was handed off to {task.get('handed_off_to_task_id')!r} and cannot be launched",
        )
    mode = str(task["task_mode"])
    client = str(task["client_id"])
    sid = str(task["session_id"])
    extra_args = list(client_args or [])
    if extra_args[:1] == ["--"]:
        extra_args = extra_args[1:]

    if mode == "research-workspace":
        ws_scope = task.get("research_workspace_scope") or {}
        wid = ws_scope.get("workspace_id")
        if not isinstance(wid, str) or not wid:
            raise SessionError("TASK_AUTH_INVALID", f"task {task_id!r} missing workspace_id")
        rc = _launch_research_workspace(
            client=client,
            workspace_id=wid,
            session_id=sid,
            client_args=extra_args,
            config=scfg,
        )
    elif mode == "canonical-readonly":
        repo_scope_dict = task.get("repository_scope") or {}
        repo_raw = repo_scope_dict.get("repo_path")
        if not isinstance(repo_raw, str) or not repo_raw:
            raise SessionError("TASK_AUTH_INVALID", f"task {task_id!r} missing repository_scope.repo_path")
        outbox_raw = (task.get("write_scope") or {}).get("outbox_dir")
        outbox_path = Path(outbox_raw) if isinstance(outbox_raw, str) and outbox_raw else None
        rc = _launch_governed_canonical_readonly(
            client=client,
            target_path=Path(repo_raw),
            outbox_dir=outbox_path,
            task_id=task_id,
            session_id=sid,
            client_args=extra_args,
            config=scfg,
            repo_subpath=str(repo_scope_dict.get("subpath") or ""),
        )
    elif mode == "managed-worktree":
        wt_raw = (task.get("repository_scope") or {}).get("worktree_path")
        if not isinstance(wt_raw, str) or not wt_raw:
            raise SessionError("TASK_AUTH_INVALID", f"task {task_id!r} missing repository_scope.worktree_path")
        cont_ctx = (task.get("recovery") or {}).get("continuation_context")
        brief_raw = cont_ctx.get("brief_path") if isinstance(cont_ctx, dict) else None
        brief_path = Path(brief_raw) if isinstance(brief_raw, str) and brief_raw else None
        rc = _launch_managed_worktree(
            client=client,
            target_path=Path(wt_raw),
            session_id=sid,
            run_id=f"agtrun-{secrets.token_hex(6)}",
            client_args=extra_args,
            config=scfg,
            continuation_brief_path=brief_path,
        )
    else:
        raise SessionError("INVALID_MODE", f"unsupported admitted task mode: {mode!r}")

    delivery_result: dict[str, Any] | None = None
    if rc == 0 and deliver_source:
        sub = delivery.submit_task_artifact(
            gcfg,
            task_id=task_id,
            source=deliver_source,
            destination=deliver_destination,
        )
        did = str(sub["delivery"]["delivery_id"])
        delivery_result = delivery.execute_delivery(
            gcfg,
            delivery_id=did,
            dry_run=dry_run_delivery,
        )
    return rc, delivery_result


def run_session(
    *,
    mode: str,
    client: str = "agy",
    path: Path | None = None,
    workspace_id: str | None = None,
    session_id: str | None = None,
    run_id: str | None = None,
    outbox_dir: Path | None = None,
    compute_sandbox: bool = False,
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
        if outbox_dir is not None:
            return _launch_governed_canonical_readonly(
                client=client,
                target_path=path or Path.cwd(),
                outbox_dir=outbox_dir,
                task_id=None,
                session_id=session_id,
                compute_sandbox=compute_sandbox,
                client_args=extra_args,
                config=cfg,
            )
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


_SUBCOMMAND_VERBS = frozenset(
    {"readiness", "admit", "launch", "task", "grant", "deliver", "fetch", "clients", "coordination"}
)


def _add_admission_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--client", default="agy")
    p.add_argument("--mode", choices=SESSION_MODES, default=None)
    p.add_argument("--needs-repo-write", action=argparse.BooleanOptionalAction, default=None)
    p.add_argument("--needs-compute", action=argparse.BooleanOptionalAction, default=None)
    p.add_argument("--needs-public-data", action=argparse.BooleanOptionalAction, default=None)
    p.add_argument("--needs-repo-read", action=argparse.BooleanOptionalAction, default=None)
    p.add_argument("--needs-report-output", action="store_true", default=False)
    p.add_argument("--repo", type=Path, default=None)
    p.add_argument("--repo-ref", default="HEAD")
    p.add_argument("--repo-subpath", default="")
    p.add_argument("--path", type=Path, default=None)
    p.add_argument("--workspace-id", default=None)
    p.add_argument("--network-profile", choices=("offline", "public-data"), default="offline")
    p.add_argument("--allow-domain", action="append", default=[])
    p.add_argument("--delivery-required", action="store_true", default=False)
    p.add_argument("--drive-grant-id", default=None)
    p.add_argument("--drive-grant-prefix", default=None)
    p.add_argument("--drive-folder-id", default=None)
    p.add_argument("--destination", default=None)
    p.add_argument("--memory-bytes", type=int, default=2 * 1024**3)


def build_subcommand_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-session", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"agent-session {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="verb", required=True)

    p_ready = sub.add_parser("readiness", help="read-only end-to-end admission & delivery readiness check")
    _add_admission_flags(p_ready)
    p_ready.add_argument("--skip-live-drive", action="store_true", default=False)
    p_ready.add_argument("--require-coordination-ready", action="store_true", default=False)
    p_ready.add_argument("--json", action="store_true", default=False)

    p_admit = sub.add_parser("admit", help="unified task admission, workspace/outbox setup, and signed task envelope")
    p_admit.add_argument("--task-id", default=None)
    p_admit.add_argument("--session-id", default=None)
    p_admit.add_argument("--repo-alias", default="repo")
    p_admit.add_argument("--readonly-file", action="append", default=[])
    p_admit.add_argument("--readonly-dir", action="append", default=[])
    p_admit.add_argument("--require-delivery-ready", action="store_true", default=False)
    p_admit.add_argument("--require-coordination-ready", action="store_true", default=False)
    p_admit.add_argument("--note", default="")
    _add_admission_flags(p_admit)

    p_launch = sub.add_parser("launch", help="launch a verified admitted task in its immutable mode")
    p_launch.add_argument("--task-id", required=True)
    p_launch.add_argument("--deliver-source", default=None)
    p_launch.add_argument("--deliver-destination", default=None)
    p_launch.add_argument("--dry-run-delivery", action="store_true", default=False)
    p_launch.add_argument("client_args", nargs=argparse.REMAINDER)

    p_task = sub.add_parser("task", help="inspect, list, continue, or formally hand off admitted tasks")
    task_sub = p_task.add_subparsers(dest="task_action", required=True)
    p_ti = task_sub.add_parser("inspect")
    p_ti.add_argument("--task-id", required=True)
    task_sub.add_parser("list")
    p_th = task_sub.add_parser("handoff")
    p_th.add_argument("--from-task-id", default=None)
    p_th.add_argument("--from-session-id", default=None)
    p_th.add_argument("--from-conversation-id", default=None)
    p_th.add_argument("--new-task-id", default=None)
    p_th.add_argument("--to-mode", required=True, choices=SESSION_MODES)
    p_th.add_argument("--client", default="agy")
    p_th.add_argument("--repo", type=Path, default=None)
    p_th.add_argument("--repo-ref", default="HEAD")
    p_th.add_argument("--repo-subpath", default="")
    p_th.add_argument("--path", type=Path, default=None)
    p_th.add_argument("--workspace-id", default=None)
    p_th.add_argument("--readonly-file", action="append", default=[])
    p_th.add_argument("--readonly-dir", action="append", default=[])
    p_th.add_argument("--network-profile", choices=("offline", "public-data"), default="offline")
    p_th.add_argument("--allow-domain", action="append", default=[])
    p_th.add_argument("--delivery-required", action="store_true", default=False)
    p_th.add_argument("--drive-grant-id", default=None)
    p_th.add_argument("--drive-grant-prefix", default=None)
    p_th.add_argument("--drive-folder-id", default=None)
    p_th.add_argument("--destination", default=None)
    p_th.add_argument("--checkpoint", action="append", default=[])
    p_th.add_argument("--governance-matter-id", default=None)
    p_th.add_argument("--summary", default="")
    p_th.add_argument("--require-coordination-ready", action="store_true", default=False)
    p_th.add_argument("--note", default="")

    p_tc = task_sub.add_parser(
        "continue",
        help="controlled legacy/old-session continuation reusing Controller lifecycle & preserved checkpoints",
    )
    p_tc.add_argument("--from-task-id", default=None)
    p_tc.add_argument("--from-session-id", default=None)
    p_tc.add_argument("--from-conversation-id", default=None)
    p_tc.add_argument("--new-task-id", default=None)
    p_tc.add_argument("--to-mode", default="managed-worktree", choices=SESSION_MODES)
    p_tc.add_argument("--client", default="agy")
    p_tc.add_argument("--repo", type=Path, default=None)
    p_tc.add_argument("--repo-ref", default="HEAD")
    p_tc.add_argument("--repo-subpath", default="")
    p_tc.add_argument("--path", type=Path, default=None)
    p_tc.add_argument(
        "--reference-handoff-worktree",
        type=Path,
        default=None,
        help="read-only reference to a frozen HANDOFF_READY/PRESERVED worktree preserved alongside a new ACTIVE --path",
    )
    p_tc.add_argument("--workspace-id", default=None)
    p_tc.add_argument("--checkpoint", action="append", default=[])
    p_tc.add_argument("--governance-matter-id", default=None)
    p_tc.add_argument("--summary", default="")
    p_tc.add_argument("--resume-retained", action="store_true", default=False)
    p_tc.add_argument("--owner", default=None)
    p_tc.add_argument("--require-coordination-ready", action="store_true", default=False)
    p_tc.add_argument("--note", default="")
    p_tc.add_argument("--launch", action="store_true", default=False)
    p_tc.add_argument("client_args", nargs=argparse.REMAINDER)

    p_coord = sub.add_parser("coordination", help="live Nexus coordination identity & readiness probes")
    coord_sub = p_coord.add_subparsers(dest="coord_action", required=True)
    p_cp = coord_sub.add_parser("probe", help="run real qp-nexus provider-probe in the current process tree")
    p_cp.add_argument("--path", type=Path, default=None)
    p_cp.add_argument("--state", type=Path, default=None)
    p_cp.add_argument("--vault", type=Path, default=None)
    p_cp.add_argument("--catalog-ref", default=None)
    p_cp.add_argument("--json", action="store_true", default=False)

    p_grant = sub.add_parser("grant", help="manage reusable scoped Google Drive target grants")
    grant_sub = p_grant.add_subparsers(dest="grant_action", required=True)
    p_gr = grant_sub.add_parser("register")
    p_gr.add_argument("--grant-id", required=True)
    p_gr.add_argument("--access", choices=("read", "write"), default="write")
    p_gr.add_argument("--read-file", action="append", metavar="PARENT_ID/FILE_ID")
    p_gr.add_argument("--prefix", required=True)
    p_gr.add_argument("--folder-id", required=True)
    p_gr.add_argument("--allow-mode", action="append", choices=delivery.DELIVERY_SOURCE_MODES, default=None)
    p_gr.add_argument("--allowed-client", action="append", default=None)
    p_gr.add_argument("--allowed-source-root", action="append", default=None)
    p_gr.add_argument("--allow-task-outbox", dest="allow_task_outbox", action="store_true", default=True)
    p_gr.add_argument("--no-task-outbox", dest="allow_task_outbox", action="store_false")
    p_gr.add_argument("--allowed-task-pattern", action="append", default=None)
    p_gr.add_argument("--pin-source-file", default=None)
    p_gr.add_argument("--pin-source-sha256", default=None)
    p_gr.add_argument("--pin-source-size", type=int, default=None)
    p_gr.add_argument("--single-use", action="store_true", default=False)
    p_gr.add_argument("--max-file-bytes", type=int, default=50 * 1024 * 1024)
    p_gr.add_argument("--max-total-bytes", type=int, default=200 * 1024 * 1024)
    p_gr.add_argument("--note", default="")
    p_gl = grant_sub.add_parser("list")
    p_gl.add_argument("--json", action="store_true", default=False)
    p_gi = grant_sub.add_parser("inspect")
    p_gi.add_argument("--grant-id", required=True)
    p_gv = grant_sub.add_parser("revoke")
    p_gv.add_argument("--grant-id", required=True)
    p_gv.add_argument("--reason", default="")

    drive_fetch.add_parser(sub)

    p_dlv = sub.add_parser("deliver", help="unified controlled artifact delivery, status, recovery, and reconciliation")
    dlv_sub = p_dlv.add_subparsers(dest="deliver_action", required=True)

    p_dreq = dlv_sub.add_parser(
        "request",
        help="submit (and optionally execute on-demand) a controlled Drive delivery using a registered drive-grant/v1",
    )
    p_dreq.add_argument("--source", "--source-file", dest="source", default=None)
    p_dreq.add_argument("--request-file", type=Path, default=None)
    p_dreq.add_argument("--drive-grant-id", default=None)
    p_dreq.add_argument("--subpath", default="")
    p_dreq.add_argument("--target-name", default=None)
    p_dreq.add_argument("--task-id", default=None)
    p_dreq.add_argument("--idempotency-key", default=None)
    p_dreq.add_argument("--delivery-id", default=None)
    p_dreq.add_argument("--dry-run", action="store_true", default=False)
    p_dreq.add_argument("--execute", action="store_true", default=False)
    p_dreq.add_argument("--wait", action="store_true", default=False)
    p_dreq.add_argument("--note", default="")
    p_dreq.add_argument("--json", action="store_true", default=False)

    p_dst = dlv_sub.add_parser("status", help="read-only status and integrity verification for a delivery")
    p_dst.add_argument("--delivery-id", required=True)
    p_dst.add_argument("--verbose", action="store_true", default=False)
    p_dst.add_argument("--json", action="store_true", default=False)

    p_drec = dlv_sub.add_parser(
        "reconcile-remote",
        help="host-admin read-only reconciliation for externally uploaded Drive objects (zero re-upload)",
    )
    p_drec.add_argument("--drive-grant-id", required=True)
    p_drec.add_argument("--remote-path", required=True)
    p_drec.add_argument("--remote-file-id", required=True)
    p_drec.add_argument("--delivery-channel", required=True, choices=delivery.EXTERNAL_RECONCILE_CHANNELS)
    p_drec.add_argument("--origin-client-id", required=True)
    p_drec.add_argument("--origin-session-id", required=True)
    p_drec.add_argument("--origin-task-id", required=True)
    p_drec.add_argument("--expected-bytes", type=int, default=None)
    p_drec.add_argument("--expected-md5", default=None)
    p_drec.add_argument("--expected-sha256", default=None)
    p_drec.add_argument("--post-hoc-remote-scan", action=argparse.BooleanOptionalAction, default=True)
    p_drec.add_argument("--delivery-id", default=None)
    p_drec.add_argument("--note", default="")
    p_drec.add_argument("--json", action="store_true", default=False)

    p_ds = dlv_sub.add_parser("submit")
    p_ds.add_argument("--task-id", required=True)
    p_ds.add_argument("--source", required=True)
    p_ds.add_argument("--source-root", choices=("auto", "worktree", "outbox"), default="auto")
    p_ds.add_argument("--destination", default=None)
    p_ds.add_argument("--drive-grant-id", default=None)
    p_ds.add_argument("--drive-grant-prefix", default=None)
    p_ds.add_argument("--drive-folder-id", default=None)
    p_ds.add_argument("--delivery-id", default=None)
    p_ds.add_argument("--note", default="")

    p_da = dlv_sub.add_parser("adopt")
    p_da.add_argument("--source-file", type=Path, required=True)
    p_da.add_argument("--expected-bytes", type=int, required=True)
    p_da.add_argument("--expected-sha256", required=True)
    p_da.add_argument("--expected-md5", default=None)
    p_da.add_argument("--origin-task-id", required=True)
    p_da.add_argument("--origin-session-id", required=True)
    p_da.add_argument("--origin-client-id", default="agy")
    p_da.add_argument("--origin-mode", default="legacy-canonical-readonly")
    p_da.add_argument("--origin-source", default="")
    p_da.add_argument("--drive-grant-id", default=None)
    p_da.add_argument("--drive-grant-prefix", default=None)
    p_da.add_argument("--drive-folder-id", default=None)
    p_da.add_argument("--destination", default=None)
    p_da.add_argument("--delivery-id", default=None)
    p_da.add_argument("--note", default="")

    p_de = dlv_sub.add_parser("execute")
    p_de.add_argument("--delivery-id", required=True)
    p_de.add_argument("--dry-run", action="store_true", default=False)
    p_de.add_argument("--allow-deleted-source", action="store_true", default=False)

    p_dr = dlv_sub.add_parser("recover")
    p_dr.add_argument("--delivery-id", required=True)
    p_dr.add_argument("--execute", action="store_true", default=False)
    p_dr.add_argument("--json", action="store_true", default=False)

    p_di = dlv_sub.add_parser("inspect")
    p_di.add_argument("--delivery-id", required=True)
    p_di.add_argument("--json", action="store_true", default=False)

    p_dl = dlv_sub.add_parser("list")
    p_dl.add_argument("--task-id", default=None)
    p_dl.add_argument("--drive-grant-id", default=None)
    p_dl.add_argument("--state", default=None)
    p_dl.add_argument("--limit", type=int, default=None)
    p_dl.add_argument(
        "--all",
        action="store_true",
        default=False,
        help="host-admin only: list all deliveries across tasks/sessions (forbidden in guarded sessions)",
    )
    p_dl.add_argument("--json", action="store_true", default=False)

    p_ddp = dlv_sub.add_parser(
        "dispatch-pending",
        help="host-trusted fixed worker advancing pending controlled deliveries (forbidden in guarded sessions)",
    )
    p_ddp.add_argument("--delivery-id", default=None)
    p_ddp.add_argument("--max-deliveries", type=int, default=8)
    p_ddp.add_argument("--json", action="store_true", default=False)

    sub.add_parser("clients", help="print authoritative cross-client compatibility matrix")
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-session", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"agent-session {TOOL_VERSION}")
    parser.add_argument("--mode", required=True, choices=SESSION_MODES)
    parser.add_argument("--client", default="agy")
    parser.add_argument("--path", type=Path, default=None)
    parser.add_argument("--workspace-id", default=None)
    parser.add_argument("--session-id", default=None)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--outbox-dir", type=Path, default=None)
    parser.add_argument(
        "--compute-sandbox",
        action="store_true",
        default=False,
        help="canonical-readonly v2: route compute tools through inner /usr/bin/bwrap (_canonical-exec) with outbox_dir RW only",
    )
    parser.add_argument("client_args", nargs=argparse.REMAINDER)
    return parser


def _dispatch_subcommand(
    raw_argv: list[str],
    *,
    session_config: SessionLaunchConfig | None = None,
    gov_config: delivery.GovernanceConfig | None = None,
) -> int:
    parser = build_subcommand_parser()
    args = parser.parse_args(raw_argv)
    scfg = session_config if session_config is not None else SessionLaunchConfig()
    gcfg = gov_config if gov_config is not None else delivery.GovernanceConfig(storage=scfg.storage)

    try:
        if args.verb == "clients":
            print(
                json.dumps(
                    {
                        "ok": True,
                        "command": "clients",
                        "clients": delivery.client_compatibility_matrix(),
                        "seven_capability_matrix": adapters.build_seven_capability_client_matrix(
                            gcfg.governance_root
                        ),
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
            return 0

        if args.verb == "coordination":
            if args.coord_action == "probe":
                res = probe_coordination_live(
                    path=args.path,
                    state_dir=args.state,
                    vault_dir=args.vault,
                    catalog_ref=args.catalog_ref,
                    config=scfg,
                )
                print(json.dumps(res, ensure_ascii=False, sort_keys=True))
                return 0 if res["ok"] else 2
            raise SessionError("UNKNOWN_SUBCOMMAND", f"unknown coordination action: {args.coord_action!r}")

        if args.verb == "readiness":
            res = delivery.evaluate_readiness(
                gcfg,
                client_id=args.client,
                mode=args.mode,
                needs_repo_write=args.needs_repo_write,
                needs_compute=args.needs_compute,
                needs_public_data=args.needs_public_data,
                needs_repo_read=args.needs_repo_read,
                needs_report_output=args.needs_report_output,
                repo_path=args.repo,
                repo_ref=args.repo_ref,
                repo_subpath=args.repo_subpath,
                worktree_path=args.path,
                workspace_id=args.workspace_id,
                network_profile=args.network_profile,
                allow_domains=args.allow_domain,
                delivery_required=args.delivery_required,
                drive_grant_id=args.drive_grant_id,
                drive_grant_prefix=args.drive_grant_prefix,
                drive_folder_id=args.drive_folder_id,
                destination=args.destination,
                memory_bytes=args.memory_bytes,
                check_live_drive=not args.skip_live_drive,
                require_coordination_ready=args.require_coordination_ready,
            )
            print(json.dumps(res, ensure_ascii=False, sort_keys=True))
            return 0 if res["ok"] else 2

        if args.verb == "admit":
            res = delivery.admit_task(
                gcfg,
                task_id=args.task_id,
                client_id=args.client,
                session_id=args.session_id,
                mode=args.mode,
                needs_repo_write=args.needs_repo_write,
                needs_compute=args.needs_compute,
                needs_public_data=args.needs_public_data,
                needs_repo_read=args.needs_repo_read,
                needs_report_output=args.needs_report_output,
                repo_path=args.repo,
                repo_ref=args.repo_ref,
                repo_subpath=args.repo_subpath,
                repo_alias=args.repo_alias,
                worktree_path=args.path,
                workspace_id=args.workspace_id,
                readonly_files=args.readonly_file,
                readonly_dirs=args.readonly_dir,
                network_profile=args.network_profile,
                allow_domains=args.allow_domain,
                delivery_required=args.delivery_required,
                drive_grant_id=args.drive_grant_id,
                drive_grant_prefix=args.drive_grant_prefix,
                drive_folder_id=args.drive_folder_id,
                destination=args.destination,
                require_delivery_ready=args.require_delivery_ready,
                require_coordination_ready=args.require_coordination_ready,
                memory_bytes=args.memory_bytes,
                note=args.note,
            )
            print(json.dumps(res, ensure_ascii=False, sort_keys=True))
            return 0

        if args.verb == "launch":
            rc, dlv_res = launch_admitted_task(
                task_id=args.task_id,
                client_args=list(args.client_args),
                deliver_source=args.deliver_source,
                deliver_destination=args.deliver_destination,
                dry_run_delivery=args.dry_run_delivery,
                session_config=scfg,
                gov_config=gcfg,
            )
            if dlv_res is not None:
                print(json.dumps(dlv_res, ensure_ascii=False, sort_keys=True))
            return rc

        if args.verb == "task":
            if args.task_action == "inspect":
                res = delivery.inspect_task(gcfg, args.task_id)
            elif args.task_action == "list":
                res = delivery.list_tasks(gcfg)
            elif args.task_action == "handoff":
                res = delivery.handoff_task(
                    gcfg,
                    from_task_id=args.from_task_id,
                    from_session_id=args.from_session_id,
                    new_task_id=args.new_task_id,
                    to_mode=args.to_mode,
                    client_id=args.client,
                    repo_path=args.repo,
                    repo_ref=args.repo_ref,
                    repo_subpath=args.repo_subpath,
                    worktree_path=args.path,
                    workspace_id=args.workspace_id,
                    readonly_files=args.readonly_file,
                    readonly_dirs=args.readonly_dir,
                    network_profile=args.network_profile,
                    allow_domains=args.allow_domain,
                    delivery_required=args.delivery_required,
                    drive_grant_id=args.drive_grant_id,
                    drive_grant_prefix=args.drive_grant_prefix,
                    drive_folder_id=args.drive_folder_id,
                    destination=args.destination,
                    origin_conversation_id=args.from_conversation_id,
                    checkpoint_paths=args.checkpoint,
                    governance_matter_id=args.governance_matter_id,
                    summary=args.summary,
                    require_coordination_ready=args.require_coordination_ready,
                    note=args.note,
                )
            elif args.task_action == "continue":
                res = delivery.continue_task(
                    gcfg,
                    from_task_id=args.from_task_id,
                    from_session_id=args.from_session_id,
                    from_conversation_id=args.from_conversation_id,
                    new_task_id=args.new_task_id,
                    to_mode=args.to_mode,
                    client_id=args.client,
                    repo_path=args.repo,
                    repo_ref=args.repo_ref,
                    repo_subpath=args.repo_subpath,
                    worktree_path=args.path,
                    reference_handoff_worktree=args.reference_handoff_worktree,
                    workspace_id=args.workspace_id,
                    checkpoint_paths=args.checkpoint,
                    governance_matter_id=args.governance_matter_id,
                    summary=args.summary,
                    resume_retained=args.resume_retained,
                    resume_owner=args.owner,
                    require_coordination_ready=args.require_coordination_ready,
                    note=args.note,
                )
                if args.launch:
                    new_tid = str(res["task"]["task_id"])
                    rc, _dlv = launch_admitted_task(
                        task_id=new_tid,
                        client_args=list(args.client_args),
                        session_config=scfg,
                        gov_config=gcfg,
                    )
                    return rc
            else:
                raise SessionError("UNKNOWN_SUBCOMMAND", f"unknown task action: {args.task_action!r}")
            print(json.dumps(res, ensure_ascii=False, sort_keys=True))
            return 0

        if args.verb == "grant":
            if args.grant_action == "register":
                pin_spec: dict[str, Any] | None = None
                pin_args = (args.pin_source_file, args.pin_source_sha256, args.pin_source_size)
                if any(x is not None for x in pin_args) or (args.single_use and args.access == "write"):
                    if not (args.pin_source_file and args.pin_source_sha256 and args.pin_source_size is not None):
                        raise SessionError(
                            "INVALID_DRIVE_GRANT",
                            "--pin-source-file, --pin-source-sha256, and --pin-source-size must all be provided together",
                        )
                    pin_spec = {
                        "path": args.pin_source_file,
                        "sha256": args.pin_source_sha256,
                        "size_bytes": args.pin_source_size,
                        "single_use": True,
                    }
                res = delivery.register_drive_grant(
                    gcfg,
                    grant_id=args.grant_id,
                    prefix=args.prefix,
                    folder_id=args.folder_id,
                    allowed_modes=args.allow_mode,
                    allowed_clients=args.allowed_client,
                    allowed_source_roots=args.allowed_source_root,
                    allow_task_outbox=args.allow_task_outbox,
                    allowed_task_id_patterns=args.allowed_task_pattern,
                    pinned_source_file=pin_spec,
                    access=args.access,
                    read_files=args.read_file,
                    single_use_read=args.single_use and args.access == "read",
                    max_file_bytes=args.max_file_bytes,
                    max_total_bytes=args.max_total_bytes,
                    note=args.note,
                )
            elif args.grant_action == "list":
                res = delivery.list_drive_grants(gcfg)
            elif args.grant_action == "inspect":
                res = {
                    "ok": True,
                    "command": "grant.inspect",
                    "grant": delivery.load_and_verify_drive_grant(
                        gcfg, args.grant_id, require_active=False
                    ),
                }
            elif args.grant_action == "revoke":
                res = delivery.revoke_drive_grant(gcfg, args.grant_id, reason=args.reason)
            else:
                raise SessionError("UNKNOWN_SUBCOMMAND", f"unknown grant action: {args.grant_action!r}")
            print(json.dumps(res, ensure_ascii=False, sort_keys=True))
            return 0

        if args.verb == "fetch":
            res = drive_fetch.run(gcfg, args)
            print(json.dumps(res, ensure_ascii=False, sort_keys=True))
            return 0

        if args.verb == "deliver":
            if args.deliver_action == "request":
                res = delivery.request_controlled_delivery(
                    gcfg,
                    source=args.source,
                    request_file=args.request_file,
                    drive_grant_id=args.drive_grant_id,
                    subpath=args.subpath,
                    target_name=args.target_name,
                    task_id=args.task_id,
                    idempotency_key=args.idempotency_key,
                    dry_run=args.dry_run,
                    execute=args.execute,
                    wait=args.wait,
                    note=args.note,
                    delivery_id=args.delivery_id,
                )
            elif args.deliver_action == "status":
                res = delivery.status_delivery(
                    gcfg,
                    args.delivery_id,
                    verbose=args.verbose,
                )
            elif args.deliver_action == "reconcile-remote":
                res = delivery.reconcile_remote_delivery(
                    gcfg,
                    drive_grant_id=args.drive_grant_id,
                    remote_path=args.remote_path,
                    remote_file_id=args.remote_file_id,
                    delivery_channel=args.delivery_channel,
                    origin_client_id=args.origin_client_id,
                    origin_session_id=args.origin_session_id,
                    origin_task_id=args.origin_task_id,
                    expected_bytes=args.expected_bytes,
                    expected_md5=args.expected_md5,
                    expected_sha256=args.expected_sha256,
                    post_hoc_remote_scan=args.post_hoc_remote_scan,
                    delivery_id=args.delivery_id,
                    note=args.note,
                )
            elif args.deliver_action == "submit":
                res = delivery.submit_task_artifact(
                    gcfg,
                    task_id=args.task_id,
                    source=args.source,
                    source_root_kind=args.source_root,
                    destination=args.destination,
                    drive_grant_id=args.drive_grant_id,
                    drive_grant_prefix=args.drive_grant_prefix,
                    drive_folder_id=args.drive_folder_id,
                    delivery_id=args.delivery_id,
                    note=args.note,
                )
            elif args.deliver_action == "adopt":
                res = delivery.adopt_legacy_artifact(
                    gcfg,
                    source_file=args.source_file,
                    expected_bytes=args.expected_bytes,
                    expected_sha256=args.expected_sha256,
                    expected_md5=args.expected_md5,
                    origin_task_id=args.origin_task_id,
                    origin_session_id=args.origin_session_id,
                    origin_client_id=args.origin_client_id,
                    origin_mode=args.origin_mode,
                    origin_source=args.origin_source,
                    drive_grant_id=args.drive_grant_id,
                    drive_grant_prefix=args.drive_grant_prefix,
                    drive_folder_id=args.drive_folder_id,
                    destination=args.destination,
                    delivery_id=args.delivery_id,
                    note=args.note,
                )
            elif args.deliver_action == "execute":
                res = delivery.execute_delivery(
                    gcfg,
                    delivery_id=args.delivery_id,
                    dry_run=args.dry_run,
                    allow_missing_source=args.allow_deleted_source,
                )
            elif args.deliver_action == "recover":
                res = delivery.recover_delivery(gcfg, args.delivery_id, execute=args.execute)
            elif args.deliver_action == "inspect":
                res = delivery.inspect_delivery(gcfg, args.delivery_id)
            elif args.deliver_action == "list":
                res = delivery.list_deliveries(
                    gcfg,
                    task_id=args.task_id,
                    drive_grant_id=args.drive_grant_id,
                    status=args.state,
                    limit=args.limit,
                    include_all=args.all,
                )
            elif args.deliver_action == "dispatch-pending":
                res = delivery.dispatch_pending_deliveries(
                    gcfg,
                    max_deliveries=args.max_deliveries,
                    delivery_id=args.delivery_id,
                )
            else:
                raise SessionError("UNKNOWN_SUBCOMMAND", f"unknown deliver action: {args.deliver_action!r}")
            print(json.dumps(res, ensure_ascii=False, sort_keys=True))
            return 0

        raise SessionError("UNKNOWN_SUBCOMMAND", f"unknown verb: {args.verb!r}")
    except delivery.GovernanceError as exc:
        print(json.dumps(exc.to_payload(), ensure_ascii=False, sort_keys=True), file=sys.stderr)
        return exc.exit_code
    except WorkspaceError as exc:
        err_payload = {"ok": False, "code": exc.code, "reason": exc.reason}
        print(json.dumps(err_payload, ensure_ascii=False, sort_keys=True), file=sys.stderr)
        return exc.exit_code
    except SessionError as exc:
        err_payload = {"ok": False, "code": exc.code, "reason": exc.reason, **exc.extra}
        print(json.dumps(err_payload, ensure_ascii=False, sort_keys=True), file=sys.stderr)
        return exc.exit_code


def main(
    argv: list[str] | None = None,
    *,
    _config: SessionLaunchConfig | None = None,
    _gov_config: delivery.GovernanceConfig | None = None,
) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] in _SUBCOMMAND_VERBS:
        return _dispatch_subcommand(raw_argv, session_config=_config, gov_config=_gov_config)
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    try:
        return run_session(
            mode=args.mode,
            client=args.client,
            path=args.path,
            workspace_id=args.workspace_id,
            session_id=args.session_id,
            run_id=args.run_id,
            outbox_dir=args.outbox_dir,
            compute_sandbox=bool(args.compute_sandbox),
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
    "build_subcommand_parser",
    "launch_admitted_task",
    "main",
    "probe_coordination_live",
    "run_session",
    "verify_agy_research_preflight",
]

if __name__ == "__main__":
    raise SystemExit(main())
