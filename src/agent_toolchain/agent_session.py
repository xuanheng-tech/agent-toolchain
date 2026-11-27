"""Three-mode `agent-session` router (`canonical-readonly`, `managed-worktree`, `research-workspace`).

Session modes are fixed at launch and cannot be upgraded from inside an active
Research Workspace session:
  - `canonical-readonly`: delegates safely to canonical read-only launch
    (`agy-worktree --mode plan --sandbox ...` for AGY, preserving existing contract).
  - `managed-worktree`: verifies linked worktree via `worktree-controller` (refusing
    protected canonical checkouts and non-governed paths) and delegates to
    `worktree-session` + client launcher.
  - `research-workspace`: launches an isolated Research Workspace AGY session with:
      * Ephemeral Model-Only HTTP CONNECT proxy (`AGY_MODEL_API_HOSTS` -> `127.0.0.1:7894`),
      * Read-only `0400` `--settings` file (`{"allowNonWorkspaceAccess": false}`),
      * Fixed `Path.home() / ".local/bin/agy"` (never honoring `AGY_BIN` env override),
      * Synchronized 1-byte pipe trampoline writing an HMAC-signed `<state_root>/sessions/<sid>.json`
        binding kernel `(pid, boot_id, start_ticks, exe_realpath)` before `agy` executes,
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
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
from typing import Any

from agent_toolchain import __version__
from agent_toolchain.research_egress import (
    DEFAULT_UPSTREAM_MODEL_PROXY,
    EphemeralModelConnectProxy,
)
from agent_toolchain.research_workspace import (
    FORBIDDEN_CLIENTS,
    StorageConfig,
    WorkspaceError,
    find_matching_ancestor_session,
    load_and_verify_workspace,
    process_identity_for_pid,
    remove_session_record,
    verify_bwrap,
    write_session_record,
)

TOOL_VERSION = __version__
SESSION_MODES = ("canonical-readonly", "managed-worktree", "research-workspace")
KNOWN_CLIENTS = ("agy", "codex", "claude", "grok", "qoder-cn")
PENDING_RESEARCH_CLIENTS = frozenset({"codex", "claude", "grok"})
FORBIDDEN_AGY_RESEARCH_FLAGS = frozenset(
    {
        "--add-dir",
        "--settings",
        "--remote-control",
        "--remote-agent",
        "--dangerously-skip-permissions",
    }
)
FORBIDDEN_CANONICAL_MODE_VALUES = frozenset({"auto", "accept-edits"})


def _default_agy_bin() -> Path:
    return Path.home() / ".local" / "bin" / "agy"


def _default_agy_worktree_bin() -> Path:
    return Path.home() / "bin" / "agy-worktree"


def _default_worktree_session_bin() -> Path:
    return Path.home() / ".local" / "bin" / "worktree-session"


def _default_wc_bin() -> Path:
    return Path.home() / ".local" / "bin" / "worktree-controller"


@dataclass(frozen=True)
class SessionLaunchConfig:
    """Internal launcher configuration (isolated tests may inject binaries/runners)."""

    storage: StorageConfig = field(default_factory=StorageConfig)
    agy_bin: Path = field(default_factory=_default_agy_bin)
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
        [str(wc), "writer-session", "describe", str(path), "--json"],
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
    if role == "canonical" or decision.get("canonical_protected") is True or code == "BLOCK_CANONICAL":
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
    for arg in client_args:
        flag = arg.split("=", 1)[0]
        if flag in FORBIDDEN_AGY_RESEARCH_FLAGS:
            raise SessionError(
                "RESEARCH_ARG_FORBIDDEN",
                f"flag {flag!r} is forbidden in isolated Research Workspace AGY sessions",
            )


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

    # Formal path is fixed (NEVER honors AGY_BIN environment override!).
    agy_bin = config.agy_bin
    if not agy_bin.is_file() or not os.access(agy_bin, os.X_OK):
        raise SessionError("AGY_BIN_UNAVAILABLE", f"AGY binary not executable at fixed path: {agy_bin}")
    agy_realpath = config.expected_exe_realpath or str(agy_bin.resolve(strict=True))

    work_dir = Path(record["work_dir"]).resolve(strict=True)
    readonly_dir = Path(record["readonly_dir"]).resolve(strict=True)
    sid = session_id or f"rws-agy-{secrets.token_hex(8)}"

    settings_tmp_dir = Path(tempfile.mkdtemp(prefix="rws-agy-settings-"))
    os.chmod(settings_tmp_dir, 0o700)
    settings_path = settings_tmp_dir / "settings.json"
    settings_path.write_text(json.dumps({"allowNonWorkspaceAccess": False}, indent=2) + "\n", encoding="utf-8")
    os.chmod(settings_path, 0o400)

    model_proxy = EphemeralModelConnectProxy(upstream_proxy=config.upstream_model_proxy)
    model_proxy.start()
    session_registered = False
    proc: subprocess.Popen[bytes] | None = None
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    prev_sigint = signal.getsignal(signal.SIGINT)
    try:
        proxy_url = model_proxy.proxy_url
        child_env = dict(os.environ)
        for drop_key in (
            "AGY_BIN",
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
            str(agy_bin),
            "--settings",
            str(settings_path),
            *client_args,
        ]

        # Synchronized 1-byte pipe trampoline: persist HMAC-signed session record BEFORE agy execs!
        read_fd, write_fd = os.pipe()
        os.set_inheritable(read_fd, True)
        os.set_inheritable(write_fd, False)
        trampoline = (
            "import json, os, sys\n"
            "fd = int(sys.argv[1])\n"
            "argv = json.loads(sys.argv[2])\n"
            "token = os.read(fd, 1)\n"
            "os.close(fd)\n"
            "if token != b'G':\n"
            "    raise SystemExit(125)\n"
            "os.execv(argv[0], argv)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", trampoline, str(read_fd), json.dumps(agy_argv)],
            cwd=str(work_dir),
            env=child_env,
            pass_fds=(read_fd,),
        )
        os.close(read_fd)

        try:
            proc_ident = process_identity_for_pid(proc.pid)
            if proc_ident is None:
                raise SessionError("SESSION_BIND_FAILED", "failed reading child /proc identity")
            write_session_record(
                config.storage,
                {
                    "session_id": sid,
                    "workspace_id": workspace_id,
                    "client_id": "agy",
                    "pid": proc_ident["pid"],
                    "boot_id": proc_ident["boot_id"],
                    "start_ticks": proc_ident["start_ticks"],
                    "exe_realpath": agy_realpath,
                    "work_dir": str(work_dir),
                    "readonly_dir": str(readonly_dir),
                    "grant_sha256": record["grant_sha256"],
                },
            )
            session_registered = True
            os.write(write_fd, b"G")
        except Exception:
            with suppress(OSError):
                os.write(write_fd, b"X")
            proc.kill()
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5)
            raise
        finally:
            with suppress(OSError):
                os.close(write_fd)

        def _forward_signal(signum: int, _frame: Any) -> None:
            if proc is not None and proc.poll() is None:
                with suppress(OSError):
                    proc.send_signal(signum)

        signal.signal(signal.SIGTERM, _forward_signal)
        signal.signal(signal.SIGINT, _forward_signal)
        return proc.wait()
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)
        if session_registered:
            remove_session_record(config.storage, sid)
        model_proxy.stop()
        with suppress(OSError):
            os.chmod(settings_path, 0o600)
        shutil.rmtree(settings_tmp_dir, ignore_errors=True)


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
    "KNOWN_CLIENTS",
    "PENDING_RESEARCH_CLIENTS",
    "SESSION_MODES",
    "TOOL_VERSION",
    "SessionError",
    "SessionLaunchConfig",
    "build_parser",
    "main",
    "run_session",
]

if __name__ == "__main__":
    raise SystemExit(main())
