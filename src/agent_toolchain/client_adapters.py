"""Unified Client Adapter Layer for Claude Code (`2.1.332`), Codex CLI, Grok CLI, and AGY.

Architecture & Trust Boundary:
  - Covers the 3-mode architecture (`canonical-readonly`, `managed-worktree`, `research-workspace`)
    and all 7 governance capabilities (Canonical Read-only, Managed Worktree, Research Workspace,
    Research Jobs, Artifact Delivery, Nexus coordination, Context/Task Recovery).
  - Separates code/contract readiness (`adapter_implemented`) from real interactive client E2E
    acceptance (`verification_status`: `"e2e_verified"` vs `"pending_acceptance"` vs `"forbidden"`).
    Unaccepted clients NEVER auto-promote to `"e2e_verified"` without a verified host acceptance
    receipt in `<governance_root>/acceptance-receipts.json`.
  - Claude Code (`claude`, e.g. `2.1.332`):
      * Generates session-scoped `0400` read-only settings files (`rws-claude-<sid>.json` /
        `crs-claude-<sid>.json` under `<state_root>/sessions/`, cleaned up on session exit).
      * NEVER modifies global `~/.claude/settings.json` or `~/.claude.json`.
      * Explicitly sets `sandbox.enabled = false` in session settings so Managed Worktree shared
        `.git` metadata operations remain unbroken while routing RWS/CRS `Bash` through inner
        `/usr/bin/bwrap` (`_session-exec` / `_canonical-exec`).
      * Injects `--settings <0400_path> --strict-mcp-config` on launch to block unapproved remote
        Claude.ai MCP connectors in governed RWS/CRS sessions while leaving normal user sessions
        untouched.
      * Enforces a full-tool `PreToolUse` matcher covering `Read|Glob|Grep|LS|NotebookRead|Edit|`
        `MultiEdit|Write|NotebookEdit|Bash|WebFetch|WebSearch|Agent|Task|mcp__.*` invoking
        `<resolved_research_workspace_bin> guard-hook --client claude`.
  - Codex CLI (`codex`) & Grok CLI (`grok`):
      * Provides launch routing, session-scoped `0400` settings/config lifecycle, hook/env/workdir
        contract wiring, `/proc` lineage detection (`codex`, `grok`), and continuation brief
        propagation (`AGENT_SESSION_CONTINUATION_BRIEF` + `SessionStart` hook compatibility).
  - QoderCN (`qoder-cn`):
      * Strictly `untrusted_isolated_forbidden` across all governed modes, Nexus writes, and
        controlled Drive deliveries (zero privilege expansion).
"""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
from typing import Any

from agent_toolchain import __version__

TOOL_VERSION = __version__
CLIENT_ADAPTER_CONTRACT = "client-adapters/v1"
CLIENT_ADAPTER_SCHEMA_VERSION = 1

SUPPORTED_MODES = ("canonical-readonly", "managed-worktree", "research-workspace")
TRUSTED_CLIENTS = ("agy", "claude", "codex", "grok")
FORBIDDEN_CLIENTS = frozenset({"qoder-cn"})
ALL_KNOWN_CLIENTS = (*TRUSTED_CLIENTS, "qoder-cn")

SEVEN_CAPABILITIES = (
    "canonical_readonly",
    "managed_worktree",
    "research_workspace",
    "research_jobs",
    "artifact_delivery",
    "nexus_coordination",
    "context_task_recovery",
)

# Session-scoped 0400 settings file prefixes under `<state_root>/sessions/`.
RWS_AGY_SETTINGS_PREFIX = "rws-settings-"
CRS_AGY_SETTINGS_PREFIX = "crs-settings-"
RWS_CLAUDE_SETTINGS_PREFIX = "rws-claude-"
CRS_CLAUDE_SETTINGS_PREFIX = "crs-claude-"
RWS_CODEX_SETTINGS_PREFIX = "rws-codex-"
CRS_CODEX_SETTINGS_PREFIX = "crs-codex-"
RWS_GROK_SETTINGS_PREFIX = "rws-grok-"
CRS_GROK_SETTINGS_PREFIX = "crs-grok-"

ALL_CLIENT_SETTINGS_PREFIXES: tuple[str, ...] = (
    RWS_AGY_SETTINGS_PREFIX,
    CRS_AGY_SETTINGS_PREFIX,
    RWS_CLAUDE_SETTINGS_PREFIX,
    CRS_CLAUDE_SETTINGS_PREFIX,
    RWS_CODEX_SETTINGS_PREFIX,
    CRS_CODEX_SETTINGS_PREFIX,
    RWS_GROK_SETTINGS_PREFIX,
    CRS_GROK_SETTINGS_PREFIX,
)

CLAUDE_DEFAULT_MODEL = "claude-fable-5-2[1m]"
CLAUDE_DEFAULT_EFFORT = "medium"

CLAUDE_FULL_PRETOOL_MATCHER = (
    "Read|Glob|Grep|LS|NotebookRead|Edit|MultiEdit|Write|NotebookEdit|"
    "Bash|WebFetch|WebSearch|Agent|Task|mcp__.*"
)

CODEX_FULL_PRETOOL_MATCHER = (
    "^(Read|Glob|Grep|LS|NotebookRead|Edit|MultiEdit|Write|NotebookEdit|"
    "Bash|exec_command|apply_patch|WebFetch|WebSearch|Agent|Task|mcp__.*)$"
)

GROK_FULL_PRETOOL_MATCHER = (
    "Read|Glob|Grep|LS|NotebookRead|Edit|MultiEdit|Write|NotebookEdit|"
    "Bash|Shell|run_terminal_command|search_replace|hashline_edit|write|"
    "read_file|hashline_read|grep|list_dir|search_tool|web_search|web_fetch|"
    "WebFetch|WebSearch|Agent|Task|mcp__.*"
)

CLAUDE_OFFLINE_DENIED_TOOLS: tuple[str, ...] = (
    "EnterWorktree",
    "WebFetch",
    "WebSearch",
    "NotebookEdit",
)

CLAUDE_PUBLIC_DATA_DENIED_TOOLS: tuple[str, ...] = (
    "EnterWorktree",
    "NotebookEdit",
)

FORBIDDEN_CLIENT_LAUNCH_FLAGS: frozenset[str] = frozenset(
    {
        "--settings",
        "--strict-mcp-config",
        "--mcp-config",
        "--dangerously-skip-permissions",
        "--permission-mode",
        "--add-dir",
        "--sandbox",
        "--remote-control",
        "--remote-agent",
    }
)

_VALID_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,95}$")
_CLAUDE_VERSION_PATH_RE = re.compile(
    r"(?:^|/)\.local/share/claude/versions/([0-9]+\.[0-9]+\.[0-9]+[^/]*)$"
)


class ClientAdapterError(Exception):
    """Fail-closed client adapter error with machine-readable code."""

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


@dataclass(frozen=True)
class ClientAdapterSpec:
    """Declarative capability, enforcement, and verification specification for a client."""

    client_id: str
    display_name: str
    trust_tier: str
    adapter_implemented: bool
    verification_status: str  # "e2e_verified" | "pending_acceptance" | "forbidden"
    default_model: str | None
    default_effort: str | None
    capabilities: dict[str, dict[str, Any]]
    enforcement_boundaries: dict[str, str]
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class SessionLaunchPlan:
    """Concrete session-scoped launch plan produced for a client in RWS or CRS mode."""

    client_id: str
    session_mode: str
    session_id: str
    working_dir: Path
    settings_path: Path
    settings_sha256: str
    hook_fingerprint: str
    hook_exe_realpath: str
    client_bin: Path
    client_exe_realpath: str
    argv: tuple[str, ...]
    env_overrides: dict[str, str] = field(default_factory=dict)
    env_unset: tuple[str, ...] = ()
    strict_mcp_isolated: bool = True
    outer_client_kernel_isolated: bool = False
    compute_boundary: str = "inner-bwrap-v2"


def settings_prefix_for_client(client_id: str, session_mode: str) -> str:
    """Return the deterministic `0400` settings filename prefix for `(client_id, session_mode)`."""
    if client_id in FORBIDDEN_CLIENTS or client_id not in TRUSTED_CLIENTS:
        raise ClientAdapterError(
            "CLIENT_FORBIDDEN",
            f"client {client_id!r} is forbidden from governed session settings generation",
        )
    if session_mode not in ("research-workspace", "canonical-readonly"):
        raise ClientAdapterError(
            "INVALID_SESSION_MODE",
            f"session settings prefix only applies to research-workspace or canonical-readonly (got {session_mode!r})",
        )
    is_rws = session_mode == "research-workspace"
    if client_id == "agy":
        return RWS_AGY_SETTINGS_PREFIX if is_rws else CRS_AGY_SETTINGS_PREFIX
    if client_id == "claude":
        return RWS_CLAUDE_SETTINGS_PREFIX if is_rws else CRS_CLAUDE_SETTINGS_PREFIX
    if client_id == "codex":
        return RWS_CODEX_SETTINGS_PREFIX if is_rws else CRS_CODEX_SETTINGS_PREFIX
    if client_id == "grok":
        return RWS_GROK_SETTINGS_PREFIX if is_rws else CRS_GROK_SETTINGS_PREFIX
    raise ClientAdapterError("CLIENT_FORBIDDEN", f"unsupported client: {client_id!r}")


def session_settings_path(
    state_root: Path,
    session_id: str,
    *,
    client_id: str = "agy",
    session_mode: str = "research-workspace",
) -> Path:
    """Compute `<state_root>/sessions/<prefix><session_id>.json` without touching global user config.

    Never returns `<state_root>/sessions/<session_id>.json` so the `0400` settings file never
    collides with the `0600` signed session record `<session_id>.json`.
    """
    if not isinstance(session_id, str) or not _VALID_SESSION_ID_RE.fullmatch(session_id):
        raise ClientAdapterError("INVALID_SESSION_ID", f"invalid session_id: {session_id!r}")
    prefix = settings_prefix_for_client(client_id, session_mode)
    clean_sid = session_id.removeprefix(prefix) if session_id.startswith(prefix) else session_id
    if not clean_sid:
        clean_sid = session_id
    candidate = state_root / "sessions" / f"{prefix}{clean_sid}.json"
    if candidate.name == f"{session_id}.json":
        candidate = state_root / "sessions" / f"{prefix}{session_id}.json"
    return candidate


def resolve_research_workspace_guard_bin(explicit_bin: Path | None = None) -> Path:
    """Resolve the trusted `research-workspace` executable for `PreToolUse` hook invocation."""
    if explicit_bin is not None:
        resolved = explicit_bin.expanduser().resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise ClientAdapterError(
                "GUARD_BIN_UNAVAILABLE",
                f"explicit research-workspace guard binary is not executable: {explicit_bin}",
            )
        return resolved

    home = Path.home()
    candidates = (
        home / ".local" / "bin" / "research-workspace",
        home / "bin" / "research-workspace",
        home
        / ".local"
        / "share"
        / "uv"
        / "tools"
        / "coding-agent-toolchain"
        / "bin"
        / "research-workspace",
    )
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve(strict=True)
    found = shutil.which("research-workspace")
    if found and Path(found).is_file() and os.access(found, os.X_OK):
        return Path(found).resolve(strict=True)
    raise ClientAdapterError(
        "GUARD_BIN_UNAVAILABLE",
        "research-workspace executable not found in trusted user bin directories",
    )


def resolve_client_binary(
    client_id: str,
    *,
    explicit_bin: Path | None = None,
    allow_missing_for_plan: bool = False,
) -> tuple[Path, str]:
    """Resolve and validate the executable binary for `client_id`.

    Returns `(client_bin_path, exe_realpath)`. For Claude Code `2.1.332`, resolves
    `~/.local/bin/claude` or `~/.local/share/claude/versions/*` to its exact realpath.
    """
    if client_id in FORBIDDEN_CLIENTS or client_id not in TRUSTED_CLIENTS:
        raise ClientAdapterError(
            "CLIENT_FORBIDDEN",
            f"client {client_id!r} is strictly forbidden by agent-session policy",
        )
    if explicit_bin is not None:
        try:
            real = explicit_bin.expanduser().resolve(strict=True)
            st = real.stat()
        except OSError as exc:
            raise ClientAdapterError(
                "CLIENT_BIN_UNAVAILABLE",
                f"{client_id} binary unavailable at {explicit_bin}: {exc}",
            ) from exc
        if not stat.S_ISREG(st.st_mode) or not os.access(real, os.X_OK):
            raise ClientAdapterError(
                "CLIENT_BIN_UNAVAILABLE",
                f"{client_id} binary is not an executable regular file: {real}",
            )
        return explicit_bin, str(real)

    home = Path.home()
    search_paths: list[Path] = [
        home / ".local" / "bin" / client_id,
        home / "bin" / client_id,
    ]
    if client_id == "claude":
        versions_dir = home / ".local" / "share" / "claude" / "versions"
        if versions_dir.is_dir():
            for ver_file in sorted(versions_dir.iterdir(), reverse=True):
                if ver_file.is_file() and os.access(ver_file, os.X_OK):
                    search_paths.append(ver_file)

    for cand in search_paths:
        if cand.is_file() and os.access(cand, os.X_OK):
            try:
                real = cand.resolve(strict=True)
                if stat.S_ISREG(real.stat().st_mode) and os.access(real, os.X_OK):
                    return cand, str(real)
            except OSError:
                continue

    found = shutil.which(client_id)
    if found:
        cand = Path(found)
        with suppress(OSError):
            real = cand.resolve(strict=True)
            if stat.S_ISREG(real.stat().st_mode) and os.access(real, os.X_OK):
                return cand, str(real)

    if allow_missing_for_plan:
        fallback = home / ".local" / "bin" / client_id
        return fallback, str(fallback)

    raise ClientAdapterError(
        "CLIENT_BIN_UNAVAILABLE",
        f"executable for client {client_id!r} not found in ~/.local/bin, ~/bin, or PATH",
    )


def build_claude_session_settings_payload(
    guard_hook_bin: Path,
    *,
    session_mode: str = "research-workspace",
    network_profile: str = "offline",
    additional_read_dirs: Sequence[Path] = (),
    include_session_start_hook: bool = True,
) -> dict[str, Any]:
    """Build session-scoped Claude Code `2.1.332` settings JSON payload.

    Invariants:
      - `permissions.defaultMode = "dontAsk"`
      - `permissions.blockReadsOutsideWorkingDirectories = true`
      - `permissions.deny = ["EnterWorktree", "WebFetch", "WebSearch", "NotebookEdit"]` (when offline)
      - `sandbox.enabled = false` (never enables Claude's built-in Bash sandbox that breaks
        Managed Worktree `.git` writes or interferes with inner `/usr/bin/bwrap` namespaces)
      - `hooks.PreToolUse` full-tool matcher invoking `<guard_hook_bin> guard-hook --client claude`
    """
    if session_mode not in ("research-workspace", "canonical-readonly"):
        raise ClientAdapterError("INVALID_SESSION_MODE", f"unsupported session_mode: {session_mode!r}")

    denied_tools = (
        list(CLAUDE_OFFLINE_DENIED_TOOLS)
        if network_profile == "offline"
        else list(CLAUDE_PUBLIC_DATA_DENIED_TOOLS)
    )
    guard_cmd = shlex.join([str(guard_hook_bin), "guard-hook", "--client", "claude"])

    hooks_block: dict[str, Any] = {
        "PreToolUse": [
            {
                "matcher": CLAUDE_FULL_PRETOOL_MATCHER,
                "hooks": [
                    {
                        "type": "command",
                        "command": guard_cmd,
                        "timeout": 30,
                    }
                ],
            }
        ]
    }
    if include_session_start_hook:
        ctx_hook = Path.home() / "bin" / "agent-session-context-hook"
        if ctx_hook.is_file() and os.access(ctx_hook, os.X_OK):
            hooks_block["SessionStart"] = [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": shlex.join([str(ctx_hook), "--client", "claude"]),
                            "timeout": 15,
                        }
                    ]
                }
            ]

    payload: dict[str, Any] = {
        "permissions": {
            "defaultMode": "dontAsk",
            "blockReadsOutsideWorkingDirectories": True,
            "additionalDirectories": [str(Path(d).resolve(strict=False)) for d in additional_read_dirs],
            "deny": denied_tools,
        },
        "sandbox": {
            "enabled": False,
        },
        "hooks": hooks_block,
    }
    return payload


def build_codex_session_settings_payload(
    guard_hook_bin: Path,
    *,
    session_mode: str = "research-workspace",
    network_profile: str = "offline",
    additional_read_dirs: Sequence[Path] = (),
) -> dict[str, Any]:
    """Build session-scoped Codex CLI hook/settings JSON payload."""
    guard_cmd = shlex.join([str(guard_hook_bin), "guard-hook", "--client", "codex"])
    return {
        "client": "codex",
        "session_mode": session_mode,
        "network_profile": network_profile,
        "additionalDirectories": [str(Path(d).resolve(strict=False)) for d in additional_read_dirs],
        "sandbox": {"enabled": False},
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": CODEX_FULL_PRETOOL_MATCHER,
                    "hooks": [
                        {
                            "type": "command",
                            "command": guard_cmd,
                            "timeout": 30,
                        }
                    ],
                }
            ]
        },
    }


def build_grok_session_settings_payload(
    guard_hook_bin: Path,
    *,
    session_mode: str = "research-workspace",
    network_profile: str = "offline",
    additional_read_dirs: Sequence[Path] = (),
) -> dict[str, Any]:
    """Build session-scoped Grok CLI hook/settings JSON payload."""
    guard_cmd = shlex.join([str(guard_hook_bin), "guard-hook", "--client", "grok"])
    return {
        "client": "grok",
        "session_mode": session_mode,
        "network_profile": network_profile,
        "additionalDirectories": [str(Path(d).resolve(strict=False)) for d in additional_read_dirs],
        "sandbox": {"enabled": False},
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": GROK_FULL_PRETOOL_MATCHER,
                    "hooks": [
                        {
                            "type": "command",
                            "command": guard_cmd,
                            "timeout": 30,
                        }
                    ],
                }
            ]
        },
    }


def build_agy_session_settings_payload() -> dict[str, Any]:
    """Build session-scoped AGY settings payload."""
    return {
        "allowNonWorkspaceAccess": False,
        "statusLine": {"enabled": False},
    }


def write_locked_0400_settings_file(
    settings_path: Path,
    payload: dict[str, Any],
) -> tuple[str, bytes]:
    """Atomically write a `0400` read-only JSON settings file under `<state_root>/sessions/`.

    Never touches `~/.claude/settings.json`, `~/.claude.json`, `~/.codex/config.toml`, or `~/.grok`.
    Returns `(sha256_hex, raw_bytes)`.
    """
    resolved_parent = settings_path.parent.resolve(strict=False)
    home = Path.home().resolve(strict=False)
    forbidden_global_Configs = (
        home / ".claude" / "settings.json",
        home / ".claude.json",
        home / ".codex" / "config.toml",
        home / ".codex" / "hooks.json",
        home / ".gemini" / "config" / "hooks.json",
        home / ".grok" / "hooks" / "worktree-controller.json",
    )
    for global_cfg in forbidden_global_Configs:
        if settings_path.resolve(strict=False) == global_cfg.resolve(strict=False):
            raise ClientAdapterError(
                "GLOBAL_CONFIG_MUTATION_FORBIDDEN",
                f"refusing to overwrite global user configuration file: {global_cfg}",
            )

    old_umask = os.umask(0o077)
    try:
        resolved_parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    finally:
        os.umask(old_umask)
    os.chmod(resolved_parent, 0o700)

    raw_bytes = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    if settings_path.exists() or settings_path.is_symlink():
        with suppress(OSError):
            if not settings_path.is_symlink():
                os.chmod(settings_path, 0o600)
            settings_path.unlink(missing_ok=True)

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    old_umask = os.umask(0o077)
    try:
        fd = os.open(settings_path, flags, 0o400)
    finally:
        os.umask(old_umask)
    try:
        view = memoryview(raw_bytes)
        written = 0
        while written < len(raw_bytes):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.fchmod(fd, 0o400)
    finally:
        os.close(fd)

    return hashlib.sha256(raw_bytes).hexdigest(), raw_bytes


def cleanup_session_settings_file(settings_path: Path | str | None) -> None:
    """Safely remove a session-scoped `0400` settings file on session exit."""
    if settings_path is None:
        return
    path = Path(settings_path)
    home = Path.home().resolve(strict=False)
    # Safety check: never unlink a global settings file even if passed by mistake.
    if path.resolve(strict=False) in {
        (home / ".claude" / "settings.json").resolve(strict=False),
        (home / ".claude.json").resolve(strict=False),
        (home / ".codex" / "hooks.json").resolve(strict=False),
        (home / ".gemini" / "config" / "hooks.json").resolve(strict=False),
    }:
        return
    with suppress(OSError):
        if path.exists() and not path.is_symlink():
            os.chmod(path, 0o600)
        path.unlink(missing_ok=True)


def compute_session_hook_fingerprint(
    settings_bytes: bytes,
    hook_exe_realpath: Path,
) -> str:
    """Compute SHA-256 fingerprint binding both the `0400` session settings bytes and guard executable bytes."""
    try:
        exe_real = hook_exe_realpath.resolve(strict=True)
        est = exe_real.stat()
    except OSError as exc:
        raise ClientAdapterError(
            "GUARD_BIN_UNAVAILABLE",
            f"guard hook executable unavailable: {hook_exe_realpath}",
        ) from exc
    if not stat.S_ISREG(est.st_mode) or not os.access(exe_real, os.X_OK):
        raise ClientAdapterError(
            "GUARD_BIN_UNAVAILABLE",
            f"guard hook executable is not an executable regular file: {exe_real}",
        )
    exe_bytes = exe_real.read_bytes()
    h = hashlib.sha256()
    h.update(settings_bytes)
    h.update(b"\x00")
    h.update(str(exe_real).encode("utf-8"))
    h.update(b"\x00")
    h.update(exe_bytes)
    return h.hexdigest()


def validate_client_extra_args(client_id: str, client_args: Sequence[str]) -> list[str]:
    """Validate user-supplied passthrough client args against forbidden security-override flags."""
    cleaned = list(client_args)
    if cleaned[:1] == ["--"]:
        cleaned = cleaned[1:]
    for tok in cleaned:
        flag = tok.split("=", 1)[0] if tok.startswith("-") else ""
        if flag in FORBIDDEN_CLIENT_LAUNCH_FLAGS:
            raise ClientAdapterError(
                "CLIENT_ARG_FORBIDDEN",
                f"flag {flag!r} is managed by agent-toolchain and forbidden in governed {client_id} launch args",
            )
    return cleaned


def _has_model_or_effort_flag(args: Sequence[str]) -> tuple[bool, bool]:
    has_model = False
    has_effort = False
    for tok in args:
        if tok in ("-m", "--model") or tok.startswith("--model="):
            has_model = True
        if tok == "--effort" or tok.startswith("--effort="):
            has_effort = True
    return has_model, has_effort


def build_client_launch_plan(
    *,
    client_id: str,
    session_mode: str,
    session_id: str,
    state_root: Path,
    working_dir: Path,
    guard_hook_bin: Path | None = None,
    client_bin: Path | None = None,
    network_profile: str = "offline",
    additional_read_dirs: Sequence[Path] = (),
    client_args: Sequence[str] = (),
    continuation_brief_path: Path | None = None,
    proxy_url: str | None = None,
    allow_missing_client_bin: bool = False,
) -> SessionLaunchPlan:
    """Create a complete session-scoped `0400` settings file and launch plan for `client_id`.

    Supports `claude` (`2.1.332`), `codex`, `grok`, and `agy` across `research-workspace`
    and `canonical-readonly`. Refuses `qoder-cn` fail-closed.
    """
    if client_id in FORBIDDEN_CLIENTS or client_id not in TRUSTED_CLIENTS:
        raise ClientAdapterError(
            "CLIENT_FORBIDDEN",
            f"client {client_id!r} is strictly forbidden by agent-session policy",
        )
    if session_mode not in ("research-workspace", "canonical-readonly"):
        raise ClientAdapterError(
            "INVALID_SESSION_MODE",
            f"build_client_launch_plan requires research-workspace or canonical-readonly (got {session_mode!r})",
        )

    validated_args = validate_client_extra_args(client_id, client_args)
    resolved_guard_bin = resolve_research_workspace_guard_bin(guard_hook_bin)
    resolved_client_bin, client_exe_real = resolve_client_binary(
        client_id,
        explicit_bin=client_bin,
        allow_missing_for_plan=allow_missing_client_bin,
    )
    settings_path = session_settings_path(
        state_root,
        session_id,
        client_id=client_id,
        session_mode=session_mode,
    )

    if client_id == "claude":
        settings_payload = build_claude_session_settings_payload(
            resolved_guard_bin,
            session_mode=session_mode,
            network_profile=network_profile,
            additional_read_dirs=additional_read_dirs,
        )
    elif client_id == "codex":
        settings_payload = build_codex_session_settings_payload(
            resolved_guard_bin,
            session_mode=session_mode,
            network_profile=network_profile,
            additional_read_dirs=additional_read_dirs,
        )
    elif client_id == "grok":
        settings_payload = build_grok_session_settings_payload(
            resolved_guard_bin,
            session_mode=session_mode,
            network_profile=network_profile,
            additional_read_dirs=additional_read_dirs,
        )
    else:
        settings_payload = build_agy_session_settings_payload()

    settings_sha256, settings_bytes = write_locked_0400_settings_file(
        settings_path,
        settings_payload,
    )
    hook_fp = compute_session_hook_fingerprint(settings_bytes, resolved_guard_bin)

    argv: list[str] = [str(resolved_client_bin)]
    if client_id == "claude":
        # Mandatory governed Claude flags: session-scoped 0400 --settings and --strict-mcp-config
        # (blocking unapproved remote Claude.ai MCP connectors without touching ~/.claude.json).
        argv.extend(["--settings", str(settings_path), "--strict-mcp-config"])
        for extra_dir in additional_read_dirs:
            argv.extend(["--add-dir", str(Path(extra_dir).resolve(strict=False))])
        has_model, has_effort = _has_model_or_effort_flag(validated_args)
        if not has_model:
            argv.extend(["--model", CLAUDE_DEFAULT_MODEL])
        if not has_effort:
            argv.extend(["--effort", CLAUDE_DEFAULT_EFFORT])
        argv.extend(validated_args)
    else:
        argv.extend(["--settings", str(settings_path)])
        for extra_dir in additional_read_dirs:
            argv.extend(["--add-dir", str(Path(extra_dir).resolve(strict=False))])
        argv.extend(validated_args)

    env_unset = (
        "AGY_BIN",
        "CLAUDE_BIN",
        "CODEX_BIN",
        "GROK_BIN",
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
    )
    env_overrides: dict[str, str] = {
        "HOME": str(Path.home()),
    }
    if client_id == "claude":
        env_overrides["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] = "1"
        env_overrides["CLAUDE_CODE_DISABLE_BACKGROUND_TASKS"] = "1"
    if continuation_brief_path is not None:
        env_overrides["AGENT_SESSION_CONTINUATION_BRIEF"] = str(continuation_brief_path)
    if proxy_url:
        env_overrides.update(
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

    return SessionLaunchPlan(
        client_id=client_id,
        session_mode=session_mode,
        session_id=session_id,
        working_dir=working_dir.resolve(strict=False),
        settings_path=settings_path,
        settings_sha256=settings_sha256,
        hook_fingerprint=hook_fp,
        hook_exe_realpath=str(resolved_guard_bin),
        client_bin=resolved_client_bin,
        client_exe_realpath=client_exe_real,
        argv=tuple(argv),
        env_overrides=env_overrides,
        env_unset=env_unset,
        strict_mcp_isolated=True,
        outer_client_kernel_isolated=False,
        compute_boundary="inner-bwrap-v2",
    )


# ---------------------------------------------------------------------------
# Kernel /proc lineage detection for Claude (`2.1.332`), Codex, Grok, and AGY
# ---------------------------------------------------------------------------


def extract_settings_arg_from_cmdline(cmdline: Sequence[str]) -> str | None:
    """Extract `--settings <path>` or `--settings=<path>` from a `/proc/<pid>/cmdline` tuple."""
    for idx, tok in enumerate(cmdline):
        if tok == "--settings" and idx + 1 < len(cmdline):
            return cmdline[idx + 1]
        if tok.startswith("--settings="):
            return tok.split("=", 1)[1]
    return None


def classify_client_from_proc_entry(
    exe_realpath: str,
    cmdline: Sequence[str] = (),
) -> tuple[str | None, str | None]:
    """Identify `(client_id, detected_version_or_None)` from `/proc/<pid>/exe` and `cmdline`.

    Matches:
      - Claude Code: `~/.local/share/claude/versions/<ver>` or basename `claude`
      - Codex CLI: basename `codex` or `codex-*` (excluding `codex-worktree*` helpers)
      - Grok CLI: basename `grok` or node invocation running `@xai/grok` / `grok`
      - AGY: basename `agy` or `antigravity*`
      - QoderCN: basename `qoder-cn` or `.qoder-cn` path (classified so callers can hard-refuse)
    """
    norm_exe = os.path.normpath(exe_realpath) if exe_realpath else ""
    base_exe = os.path.basename(norm_exe)

    # 1. QoderCN detection (for explicit refusal).
    if base_exe == "qoder-cn" or "/.qoder-cn/" in norm_exe:
        return "qoder-cn", None
    for tok in cmdline[:3]:
        if os.path.basename(tok) == "qoder-cn" or "/.qoder-cn/" in tok:
            return "qoder-cn", None

    # 2. Claude Code versioned binary path (`~/.local/share/claude/versions/2.1.332`).
    m_claude = _CLAUDE_VERSION_PATH_RE.search(norm_exe)
    if m_claude:
        return "claude", m_claude.group(1)
    if base_exe in {"claude", "claude-code"}:
        return "claude", None

    # 3. AGY binary path.
    if base_exe == "agy" or "/antigravity-cli/" in norm_exe:
        return "agy", None

    # 4. Codex CLI binary path.
    if base_exe == "codex" or (
        base_exe.startswith("codex-")
        and not base_exe.startswith("codex-worktree")
        and not base_exe.startswith("codex-admin")
    ):
        return "codex", None

    # 5. Grok CLI binary path.
    if base_exe == "grok":
        return "grok", None

    # 6. Check argv[0] / script target in cmdline for wrapper/node invocations.
    for tok in cmdline[:4]:
        if not tok or tok.startswith("-"):
            continue
        m_cmd_claude = _CLAUDE_VERSION_PATH_RE.search(tok)
        if m_cmd_claude:
            return "claude", m_cmd_claude.group(1)
        b = os.path.basename(tok)
        if b in {"claude", "claude-code"}:
            return "claude", None
        if b == "agy":
            return "agy", None
        if b == "codex":
            return "codex", None
        if b == "grok" or "/.grok/" in tok:
            return "grok", None

    return None, None


def verify_proc_ancestor_matches_client_session(
    ancestor: dict[str, Any],
    session_record: dict[str, Any],
) -> tuple[bool, str]:
    """Verify a `/proc` ancestor entry matches a signed session record for any trusted client.

    Checks:
      1. Exact `(pid, boot_id, start_ticks)` and non-zombie state.
      2. `exe_realpath` matches `session_record["exe_realpath"]` (or resolves to the same
         Claude version binary under `~/.local/share/claude/versions/*`).
      3. `--settings <path>` in `/proc/<pid>/cmdline` matches `session_record["settings_path"]`.
      4. For `claude` in RWS/CRS modes, verifies `--strict-mcp-config` is present on `cmdline`
         when `session_record.get("strict_mcp_isolated")` is True.
    """
    if ancestor.get("pid") != session_record.get("pid"):
        return False, "pid mismatch"
    if ancestor.get("boot_id") != session_record.get("boot_id"):
        return False, "boot_id mismatch"
    if ancestor.get("start_ticks") != session_record.get("start_ticks"):
        return False, "start_ticks mismatch"
    if ancestor.get("state") == "Z":
        return False, "process is a zombie"

    expected_exe = str(session_record.get("exe_realpath") or "")
    observed_exe = str(ancestor.get("exe_realpath") or "")
    if not expected_exe or not observed_exe:
        return False, "missing exe_realpath"
    if os.path.normpath(observed_exe) != os.path.normpath(expected_exe):
        return False, f"executable mismatch ({observed_exe!r} != {expected_exe!r})"

    cmdline = tuple(ancestor.get("cmdline") or ())
    recorded_settings = session_record.get("settings_path")
    if recorded_settings is not None:
        observed_settings = extract_settings_arg_from_cmdline(cmdline)
        if not observed_settings or os.path.normpath(observed_settings) != os.path.normpath(
            str(recorded_settings)
        ):
            return False, "settings_path cmdline binding mismatch"

    if (
        session_record.get("client_id") == "claude"
        and session_record.get("strict_mcp_isolated") is True
        and "--strict-mcp-config" not in cmdline
    ):
        return False, "claude session missing required --strict-mcp-config on cmdline"

    return True, ""


# ---------------------------------------------------------------------------
# Honest 7-Capability Cross-Client Matrix & Acceptance Receipt Inspection
# ---------------------------------------------------------------------------


def load_verified_acceptance_receipts(governance_root: Path | None = None) -> dict[str, Any]:
    """Read host-verified E2E acceptance receipts from `<governance_root>/acceptance-receipts.json`.

    Never auto-promotes unaccepted clients: a client/mode is only marked `e2e_verified` in runtime
    receipts if the UID-owned `0600` receipt file explicitly records a passing L4 E2E verification.
    """
    groot = (
        governance_root
        if governance_root is not None
        else (Path.home() / ".local" / "state" / "agent-toolchain" / "governance" / "v1")
    )
    receipt_path = groot / "acceptance-receipts.json"
    if not receipt_path.exists() or receipt_path.is_symlink():
        return {}
    try:
        st = receipt_path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o022):
            return {}
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema_version") != 1:
            return {}
        return data
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}


def build_seven_capability_client_matrix(
    governance_root: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Build the 7-capability matrix across `agy`, `claude`, `codex`, `grok`, and `qoder-cn`.

    Honesty invariant:
      - Distinguishes `adapter_implemented` (code & L2/L3 contract tests ready) from
        `verification_status` (`"e2e_verified"` vs `"pending_acceptance"` vs `"forbidden"`).
      - `claude`, `codex`, and `grok` remain `"pending_acceptance"` for `research_workspace` and
        strict `canonical_readonly` until real user-authorized L4 client sessions are executed and
        recorded in `acceptance-receipts.json`.
    """
    receipts = load_verified_acceptance_receipts(governance_root)
    verified_clients = receipts.get("clients") if isinstance(receipts.get("clients"), dict) else {}

    def _mode_verification(client_id: str, mode_key: str, default_status: str) -> str:
        c_rec = verified_clients.get(client_id)
        if isinstance(c_rec, dict):
            modes = c_rec.get("verified_modes")
            if isinstance(modes, list) and mode_key in modes and c_rec.get("e2e_verified") is True:
                return "e2e_verified"
        return default_status

    return {
        "agy": {
            "client_id": "agy",
            "display_name": "Antigravity CLI (AGY 1.5.x)",
            "trust_tier": "trusted_cooperative_fence",
            "adapter_implemented": True,
            "verification_status": "e2e_verified",
            "outer_client_kernel_isolated": False,
            "inner_compute_boundary": "bwrap_unshare_all_net",
            "capabilities": {
                "canonical_readonly": {
                    "adapter_implemented": True,
                    "verification_status": "e2e_verified",
                    "enforcement": "PreToolUse guard + 0400 crs-settings + inner _canonical-exec bwrap",
                },
                "managed_worktree": {
                    "adapter_implemented": True,
                    "verification_status": "e2e_verified",
                    "enforcement": "worktree-session bwrap + agy-worktree-hook + Controller writer lease",
                },
                "research_workspace": {
                    "adapter_implemented": True,
                    "verification_status": "e2e_verified",
                    "enforcement": "PreToolUse guard + 0400 rws-settings + Model-Only CONNECT proxy + inner _session-exec bwrap",
                },
                "research_jobs": {
                    "adapter_implemented": True,
                    "verification_status": "e2e_verified",
                    "enforcement": "research-workspace job CLI + host systemd worker + policy grant binding",
                },
                "artifact_delivery": {
                    "adapter_implemented": True,
                    "verification_status": "e2e_verified",
                    "enforcement": "agent-session deliver request + 0400 staging + secret/Holdout scan + Size/MD5 readback",
                },
                "nexus_coordination": {
                    "adapter_implemented": True,
                    "verification_status": "e2e_verified",
                    "enforcement": "whole-session managed-worktree /proc holder + run_id + Controller ACTIVE lease",
                },
                "context_task_recovery": {
                    "adapter_implemented": True,
                    "verification_status": "e2e_verified",
                    "enforcement": "AGENT_SESSION_CONTINUATION_BRIEF 0600 envelope + PreInvocation hook",
                },
            },
        },
        "claude": {
            "client_id": "claude",
            "display_name": "Claude Code (2.1.332)",
            "trust_tier": "trusted_pending_acceptance",
            "adapter_implemented": True,
            "verification_status": _mode_verification("claude", "research-workspace", "pending_acceptance"),
            "default_model": CLAUDE_DEFAULT_MODEL,
            "default_effort": CLAUDE_DEFAULT_EFFORT,
            "outer_client_kernel_isolated": False,
            "inner_compute_boundary": "bwrap_unshare_all_net",
            "capabilities": {
                "canonical_readonly": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("claude", "canonical-readonly", "pending_acceptance"),
                    "enforcement": (
                        "session-scoped 0400 crs-claude-<sid>.json + --strict-mcp-config + "
                        "full-tool PreToolUse guard-hook + inner _canonical-exec bwrap (sandbox.enabled=false)"
                    ),
                },
                "managed_worktree": {
                    "adapter_implemented": True,
                    "verification_status": "e2e_verified",
                    "enforcement": (
                        "worktree-session + claude-worktree-hook + Controller writer lease "
                        "(global sandbox.enabled kept false so shared .git/worktrees metadata writes succeed)"
                    ),
                },
                "research_workspace": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("claude", "research-workspace", "pending_acceptance"),
                    "enforcement": (
                        "session-scoped 0400 rws-claude-<sid>.json + --strict-mcp-config + "
                        "full-tool PreToolUse guard-hook + inner _session-exec bwrap"
                    ),
                },
                "research_jobs": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("claude", "research-jobs", "pending_acceptance"),
                    "enforcement": "allowlisted research-workspace job {submit,status,run,recover,cancel,result,list} in PreToolUse",
                },
                "artifact_delivery": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("claude", "artifact-delivery", "pending_acceptance"),
                    "enforcement": (
                        "mcp__.* blocked in governed RWS/CRS; enforces agent-session deliver request; "
                        "unmanaged external Claude.ai Drive uploads only eligible for RECONCILED_EXTERNAL_READONLY"
                    ),
                },
                "nexus_coordination": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("claude", "nexus-coordination", "pending_acceptance"),
                    "enforcement": "whole-session managed-worktree /proc holder (~/.local/share/claude/versions/*) + run_id",
                },
                "context_task_recovery": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("claude", "context-task-recovery", "pending_acceptance"),
                    "enforcement": "AGENT_SESSION_CONTINUATION_BRIEF 0600 envelope + SessionStart hookSpecificOutput.additionalContext",
                },
            },
        },
        "codex": {
            "client_id": "codex",
            "display_name": "Codex CLI",
            "trust_tier": "trusted_pending_acceptance",
            "adapter_implemented": True,
            "verification_status": _mode_verification("codex", "research-workspace", "pending_acceptance"),
            "outer_client_kernel_isolated": False,
            "inner_compute_boundary": "bwrap_unshare_all_net",
            "capabilities": {
                "canonical_readonly": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("codex", "canonical-readonly", "pending_acceptance"),
                    "enforcement": "session-scoped 0400 crs-codex-<sid>.json + PreToolUse guard-hook + inner _canonical-exec bwrap",
                },
                "managed_worktree": {
                    "adapter_implemented": True,
                    "verification_status": "e2e_verified",
                    "enforcement": "worktree-session + codex-worktree-hook + Controller writer lease",
                },
                "research_workspace": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("codex", "research-workspace", "pending_acceptance"),
                    "enforcement": "session-scoped 0400 rws-codex-<sid>.json + PreToolUse guard-hook + inner _session-exec bwrap",
                },
                "research_jobs": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("codex", "research-jobs", "pending_acceptance"),
                    "enforcement": "allowlisted research-workspace job CLI in PreToolUse",
                },
                "artifact_delivery": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("codex", "artifact-delivery", "pending_acceptance"),
                    "enforcement": "agent-session deliver request via PreToolUse allowlist",
                },
                "nexus_coordination": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("codex", "nexus-coordination", "pending_acceptance"),
                    "enforcement": "whole-session managed-worktree /proc holder + run_id",
                },
                "context_task_recovery": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("codex", "context-task-recovery", "pending_acceptance"),
                    "enforcement": "AGENT_SESSION_CONTINUATION_BRIEF + SessionStart hookSpecificOutput.additionalContext",
                },
            },
        },
        "grok": {
            "client_id": "grok",
            "display_name": "Grok CLI",
            "trust_tier": "trusted_pending_acceptance",
            "adapter_implemented": True,
            "verification_status": _mode_verification("grok", "research-workspace", "pending_acceptance"),
            "outer_client_kernel_isolated": False,
            "inner_compute_boundary": "bwrap_unshare_all_net",
            "capabilities": {
                "canonical_readonly": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("grok", "canonical-readonly", "pending_acceptance"),
                    "enforcement": "session-scoped 0400 crs-grok-<sid>.json + PreToolUse guard-hook + inner _canonical-exec bwrap",
                },
                "managed_worktree": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("grok", "managed-worktree", "pending_acceptance"),
                    "enforcement": "worktree-session + grok-worktree-hook + Controller writer lease",
                },
                "research_workspace": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("grok", "research-workspace", "pending_acceptance"),
                    "enforcement": "session-scoped 0400 rws-grok-<sid>.json + PreToolUse guard-hook + inner _session-exec bwrap",
                },
                "research_jobs": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("grok", "research-jobs", "pending_acceptance"),
                    "enforcement": "allowlisted research-workspace job CLI in PreToolUse",
                },
                "artifact_delivery": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("grok", "artifact-delivery", "pending_acceptance"),
                    "enforcement": "agent-session deliver request via PreToolUse allowlist",
                },
                "nexus_coordination": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("grok", "nexus-coordination", "pending_acceptance"),
                    "enforcement": "whole-session managed-worktree /proc holder + run_id",
                },
                "context_task_recovery": {
                    "adapter_implemented": True,
                    "verification_status": _mode_verification("grok", "context-task-recovery", "pending_acceptance"),
                    "enforcement": "AGENT_SESSION_CONTINUATION_BRIEF + SessionStart hookSpecificOutput.additionalContext",
                },
            },
        },
        "qoder-cn": {
            "client_id": "qoder-cn",
            "display_name": "QoderCN (Untrusted Executor)",
            "trust_tier": "untrusted_isolated_forbidden",
            "adapter_implemented": False,
            "verification_status": "forbidden",
            "outer_client_kernel_isolated": False,
            "inner_compute_boundary": "forbidden",
            "capabilities": {
                cap: {
                    "adapter_implemented": False,
                    "verification_status": "forbidden",
                    "enforcement": "hard refusal (CLIENT_FORBIDDEN) across all governed modes, Nexus writes, and Drive delivery",
                }
                for cap in SEVEN_CAPABILITIES
            },
        },
    }


__all__ = [
    "ALL_CLIENT_SETTINGS_PREFIXES",
    "ALL_KNOWN_CLIENTS",
    "CLAUDE_DEFAULT_EFFORT",
    "CLAUDE_DEFAULT_MODEL",
    "CLAUDE_FULL_PRETOOL_MATCHER",
    "CLAUDE_OFFLINE_DENIED_TOOLS",
    "CLAUDE_PUBLIC_DATA_DENIED_TOOLS",
    "CLIENT_ADAPTER_CONTRACT",
    "CLIENT_ADAPTER_SCHEMA_VERSION",
    "CODEX_FULL_PRETOOL_MATCHER",
    "CRS_AGY_SETTINGS_PREFIX",
    "CRS_CLAUDE_SETTINGS_PREFIX",
    "CRS_CODEX_SETTINGS_PREFIX",
    "CRS_GROK_SETTINGS_PREFIX",
    "FORBIDDEN_CLIENTS",
    "FORBIDDEN_CLIENT_LAUNCH_FLAGS",
    "GROK_FULL_PRETOOL_MATCHER",
    "RWS_AGY_SETTINGS_PREFIX",
    "RWS_CLAUDE_SETTINGS_PREFIX",
    "RWS_CODEX_SETTINGS_PREFIX",
    "RWS_GROK_SETTINGS_PREFIX",
    "SEVEN_CAPABILITIES",
    "SUPPORTED_MODES",
    "TOOL_VERSION",
    "TRUSTED_CLIENTS",
    "ClientAdapterError",
    "ClientAdapterSpec",
    "SessionLaunchPlan",
    "build_agy_session_settings_payload",
    "build_claude_session_settings_payload",
    "build_client_launch_plan",
    "build_codex_session_settings_payload",
    "build_grok_session_settings_payload",
    "build_seven_capability_client_matrix",
    "classify_client_from_proc_entry",
    "cleanup_session_settings_file",
    "compute_session_hook_fingerprint",
    "extract_settings_arg_from_cmdline",
    "load_verified_acceptance_receipts",
    "resolve_client_binary",
    "resolve_research_workspace_guard_bin",
    "session_settings_path",
    "settings_prefix_for_client",
    "validate_client_extra_args",
    "verify_proc_ancestor_matches_client_session",
    "write_locked_0400_settings_file",
]
