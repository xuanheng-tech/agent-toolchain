"""Unified Task Admission, Reusable Scoped Drive Grants, and Controlled Artifact Delivery.

Contracts implemented (all reusing host-only ``0600`` HMAC authority and hash-chained
audit logs under ``Path.home() / ".local/state/agent-toolchain/governance/v1"``):

  - ``drive-grant/v1``: Reusable scoped Google Drive destination grants pinned to an
    exact non-root ``<remote>:<prefix>`` and verified live ``target_folder_id``. Never
    upgrades a folder grant to whole-Drive access and hard-denies protected folder IDs.
  - ``task-admission/v1``: Pre-launch unified task admission, deterministic mode selection
    (``canonical-readonly``, ``managed-worktree``, ``research-workspace``), separate
    ``research_execution_readiness`` vs. ``artifact_delivery_readiness``, explicit degraded
    mode with durable pending delivery obligation, zero writer-slot consumption for
    off-repo research/read-only inspection, and formal lifecycle handoff.
  - ``artifact-delivery/v1``: Cross-mode host-trusted artifact submission, explicit
    legacy-session artifact adoption (single-file, non-mutating, exact byte/SHA-256/MD5
    identity check), immutable ``0400`` sealed staging, path-traversal/symlink/hardlink/
    TOCTOU/content-replacement detection, sensitive/credential/Holdout/protected-account
    scanning, folder-ID-bound ``rclone`` delivery, strict overwrite refusal, remote Size +
    MD5 readback, durable HMAC-signed receipts, and idempotent lost-receipt recovery.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
from typing import Any

from agent_toolchain import __version__
from agent_toolchain import research_workspace as rw

TOOL_VERSION = __version__
GOVERNANCE_SCHEMA_VERSION = 1
DRIVE_GRANT_CONTRACT = "drive-grant/v1"
TASK_ADMISSION_CONTRACT = "task-admission/v1"
ARTIFACT_DELIVERY_CONTRACT = "artifact-delivery/v1"

TASK_MODES = ("canonical-readonly", "managed-worktree", "research-workspace")
DELIVERABLE_TASK_STATES = frozenset({"ADMITTED", "DELIVERED", "ACTIVE", "RESUMED"})
DELIVERY_PRINCIPAL_TYPES = (
    "strict_crs",
    "managed_worktree_agent",
    "bare_client_session",
    "host_admin",
)
DELIVERY_SOURCE_MODES = (
    "canonical-readonly",
    "managed-worktree",
    "research-workspace",
    "legacy-recovery",
)
READINESS_STATUSES = ("READY", "DEGRADED_DEFERRED", "BLOCKED", "NOT_REQUIRED")
DELIVERY_STATUSES = (
    "REQUESTED",
    "REQUESTED_AWAITING_HOST_EXECUTION",
    "SUBMITTED",
    "ADOPTED_READY",
    "UPLOADING",
    "DRY_RUN",
    "VERIFIED_DELIVERED",
    "PARTIAL_FAILED",
    "PARTIAL_INTERRUPTED",
    "VERIFICATION_FAILED",
    "RECONCILED_EXTERNAL_READONLY",
    "RECONCILED_EXTERNAL_SENSITIVE_ALERT",
)
EXTERNAL_RECONCILE_CHANNELS = (
    "claude-native-gdrive-mcp",
    "manual-rclone",
    "web-ui-upload",
    "other-external",
)

_VALID_GOV_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,79}$")
_VALID_IDEM_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$")
_VALID_DRIVE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,128}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_CONTROLLED_FORBIDDEN_SHELL_CHARS = re.compile(r"[;&|<>$`(){}\n\r\x00*?\[\]#~\\]")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

# Generic protected path segments (Holdout, broker/account credentials, private key stores).
FORBIDDEN_PROTECTED_PATH_SEGMENTS = frozenset(
    {
        "holdout",
        "sealed_holdout",
        "sealed-holdout",
        "broker_credentials",
        "account_secrets",
        "trading_credentials",
        "private_keys",
    }
)

# Re-export authoritative sensitive/Holdout/credential patterns (single source of truth in research_workspace).
EXTENDED_SENSITIVE_PATTERNS = rw.SENSITIVE_PATTERNS


class GovernanceError(Exception):
    """Fail-closed governance/admission/delivery error carrying structured code & recovery info."""

    def __init__(
        self,
        code: str,
        reason: str,
        *,
        exit_code: int = 2,
        recovery_state: str | None = None,
        next_steps: list[str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.exit_code = exit_code
        self.recovery_state = recovery_state
        self.next_steps = list(next_steps) if next_steps else []
        self.extra = dict(extra) if extra else {}

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "code": self.code,
            "reason": self.reason,
        }
        if self.recovery_state:
            payload["recovery_state"] = self.recovery_state
        if self.next_steps:
            payload["next_steps"] = self.next_steps
        payload.update(self.extra)
        return payload


def default_governance_root() -> Path:
    """Authoritative governance state root fixed under Path.home()."""
    return (
        Path.home() / ".local" / "state" / "agent-toolchain" / "governance" / "v1"
    ).resolve(strict=False)


def default_outbox_root() -> Path:
    """Authoritative host-managed task deliverable outbox root fixed under Path.home()."""
    return (Path.home() / ".local" / "share" / "agent-toolchain" / "outbox").resolve(strict=False)


def default_controlled_source_roots() -> tuple[Path, ...]:
    """Fixed host-trusted deliverable source roots for un-admitted controlled delivery requests."""
    home = Path.home().resolve(strict=False)
    return (
        (home / "outputs").resolve(strict=False),
        (home / "文档").resolve(strict=False),
        default_outbox_root(),
    )


@dataclass(frozen=True)
class GovernanceConfig:
    """Internal governance configuration (isolated tests inject roots and runners)."""

    governance_root: Path = field(default_factory=default_governance_root)
    outbox_root: Path = field(default_factory=default_outbox_root)
    controlled_source_roots: tuple[Path, ...] | None = None
    storage: rw.StorageConfig = field(default_factory=rw.StorageConfig)
    start_pid: int | None = None
    wc_describe_runner: Callable[[Path], dict[str, Any]] | None = None
    wc_host_check_runner: Callable[[Path], dict[str, Any]] | None = None
    wc_status_runner: Callable[[Path], dict[str, Any]] | None = None
    wc_integration_queue_runner: Callable[[Path], dict[str, Any] | list[dict[str, Any]] | None] | None = None
    wc_resume_runner: Callable[[Path, Path, int, str], dict[str, Any]] | None = None
    agy_preflight_runner: Callable[[], dict[str, Any]] | None = None
    rclone_available_check: Callable[[], tuple[bool, str | None]] | None = None
    rclone_bytes_runner: Callable[[list[str]], tuple[int, bytes, str]] | None = None
    worktree_session_bin: Path | None = None
    agy_worktree_bin: Path | None = None
    qp_nexus_bin: Path | None = None
    delivery_wait_timeout_seconds: float = 30.0
    delivery_wait_poll_interval_seconds: float = 0.2
    delivery_wait_hook: Callable[[str], None] | None = None


# ---------------------------------------------------------------------------
# Shared sensitive-content & protected-path verification
# ---------------------------------------------------------------------------


def is_protected_or_sensitive_path(path: Path, *, extra_forbidden_roots: tuple[Path, ...] = ()) -> bool:
    """Return True if ``path`` touches system, credential, state, or Holdout-protected paths."""
    resolved = path.resolve(strict=False)
    for root in extra_forbidden_roots:
        rr = root.resolve(strict=False)
        if resolved == rr or resolved.is_relative_to(rr):
            return True
    if rw._is_forbidden_sensitive_host_path(resolved):
        return True
    lowered_parts = [part.lower() for part in resolved.parts]
    for seg in lowered_parts:
        if seg in FORBIDDEN_PROTECTED_PATH_SEGMENTS:
            return True
        if "holdout" in seg and any(tok in seg for tok in ("sealed", "raw", "private", "secret")):
            return True
    return False


def scan_bytes_for_sensitive_or_protected_data(raw: bytes, label: str) -> None:
    """Scan artifact bytes for credentials, secrets, Holdout markers, and protected account data."""
    try:
        rw._scan_bytes_for_secrets(raw, label)
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc


def _ensure_gov_key(gov_root: Path) -> bytes:
    try:
        return rw.ensure_authority_key(gov_root)
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc


def _read_gov_key(gov_root: Path) -> bytes:
    try:
        return rw.read_authority_key(gov_root)
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc


def _verify_gov_audit(audit_path: Path, key: bytes) -> list[dict[str, Any]]:
    try:
        return rw.verify_audit_log(audit_path, key)
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc


def _append_gov_audit(audit_path: Path, key: bytes, entry: dict[str, Any]) -> dict[str, Any]:
    try:
        return rw._append_audit_chained(audit_path, key, entry)
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc


def _ensure_gov_private_dir(path: Path, *, create: bool = True) -> None:
    try:
        rw._ensure_private_dir(path, create=create)
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc


def _validate_gov_destination(destination: str, grant_dict: dict[str, Any]) -> tuple[str, str, str, str]:
    try:
        return rw._validate_delivery_destination(destination, {"drive_delivery_grant": grant_dict})
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc


def _open_dir_no_symlinks(path: Path, *, invalid_code: str = "DELIVER_INVALID_SOURCE") -> tuple[int, os.stat_result]:
    """Open an absolute directory walking from ``/`` via ``dir_fd`` + ``O_NOFOLLOW``."""
    if not path.is_absolute():
        raise GovernanceError(invalid_code, f"directory path must be absolute: {path}")
    raw_str = str(path)
    if "\x00" in raw_str:
        raise GovernanceError(invalid_code, f"NUL byte refused in path: {path!r}")
    parts = [p for p in path.parts[1:] if p]
    if any(p in {".", ".."} for p in parts):
        raise GovernanceError(invalid_code, f"path traversal component refused: {path}")
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | _O_CLOEXEC)
    try:
        for part in parts:
            try:
                st = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
            except FileNotFoundError as exc:
                raise GovernanceError(invalid_code, f"directory component missing ({part!r}): {path}") from exc
            except OSError as exc:
                raise GovernanceError(invalid_code, f"cannot stat directory component ({part!r}): {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise GovernanceError("DELIVER_SYMLINK_REFUSED", f"symlink component refused in path: {path}")
            if not stat.S_ISDIR(st.st_mode):
                raise GovernanceError(invalid_code, f"non-directory component ({part!r}) in path: {path}")
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            except OSError as exc:
                raise GovernanceError("DELIVER_SYMLINK_REFUSED", f"cannot safely open directory {path}: {exc}") from exc
            nxt_st = os.fstat(nxt)
            if not stat.S_ISDIR(nxt_st.st_mode) or (nxt_st.st_dev, nxt_st.st_ino) != (st.st_dev, st.st_ino):
                os.close(nxt)
                raise GovernanceError("DELIVER_TOCTOU_REFUSED", f"directory identity changed while traversing: {path}")
            os.close(cur_fd)
            cur_fd = nxt
        final_st = os.fstat(cur_fd)
        return cur_fd, final_st
    except BaseException:
        with suppress(OSError):
            os.close(cur_fd)
        raise


def _validate_gov_id(value: str, *, field_name: str, code: str) -> str:
    cleaned = value.strip()
    if not _VALID_GOV_ID_RE.fullmatch(cleaned) or ".." in cleaned:
        raise GovernanceError(code, f"invalid {field_name}: {value!r}")
    return cleaned


def _compute_record_mac(key: bytes, record: dict[str, Any], mac_field: str) -> str:
    unsigned = {k: v for k, v in record.items() if k != mac_field}
    return rw._hmac_hex(key, rw.canonical_json_bytes(unsigned))


_UID_MAP_PATH = Path("/proc/self/uid_map")
_CGROUP_PATH = Path("/proc/self/cgroup")
_INITIAL_USER_NS_UID_MAP = ("0", "0", "4294967295")


def _user_namespace_violation() -> str | None:
    try:
        uid_map = tuple(_UID_MAP_PATH.read_text(encoding="ascii").split())
    except OSError as exc:
        return f"cannot read {_UID_MAP_PATH}: {exc}"
    if uid_map != _INITIAL_USER_NS_UID_MAP:
        return "caller runs inside a non-initial user namespace (agent write floor or sandbox)"
    return None


def _agent_lineage_violation(start_pid: int | None, *, allow_agent_ancestor: bool) -> str | None:
    try:
        for ancestor in rw.collect_ancestor_lineage(start_pid):
            provider = _detect_provider_ancestor_from_lineage([ancestor])
            if provider is not None and not allow_agent_ancestor:
                return f"agent client {provider['provider']!r} (pid {provider['pid']}) is in the caller's process ancestry"
    except GovernanceError as exc:
        return exc.reason
    return None


def host_terminal_violation(
    start_pid: int | None = None, *, agent_request_bound: bool = False, allow_agent_ancestor: bool = False
) -> str | None:
    """Return why the caller is not the user's own host terminal, or ``None`` when it is.

    Host-only verbs (grant/policy administration, admission, delivery execute/dispatch, job
    worker) use this check. Kernel facts identify
    the contexts a same-UID agent runs in, whatever command text it uses:

    - a non-initial user namespace (the Worktree Controller write floor and every bwrap sandbox);
    - a verified agent client process (claude/codex/grok/agy) in the ``/proc`` ancestry;
    - an agent-child service cgroup after the user manager reparents a supervised command.

    ``allow_agent_ancestor`` admits ordinary host agents for read grants, research policy
    administration, fixed research acceptance and the fixed dispatcher installer. Forbidden
    clients still fail lineage validation. ``agent_request_bound`` also admits supervised agents
    on the controlled ``deliver request/recover --execute`` path after grant binding.

    Residual risk (outside the declared threat model): an agent that deliberately detaches a
    process from its own ancestry through a same-UID service manager (``systemd-run --user``,
    ``at``, cron) is not detected here.
    """
    violation = _user_namespace_violation()
    if violation is None and not agent_request_bound:
        # systemd, rather than the observer, is the parent of an agent-child service.
        try:
            groups = _CGROUP_PATH.read_bytes()
        except OSError as exc:
            return f"cannot read {_CGROUP_PATH}: {exc}"
        if re.search(rb"/agent-child-[A-Za-z0-9_.-]+\.service(?:/|$)", groups, re.MULTILINE):
            return "caller runs in an agent-child user service"
        violation = _agent_lineage_violation(start_pid, allow_agent_ancestor=allow_agent_ancestor)
    return violation


def _ensure_trusted_host_caller(
    config: GovernanceConfig, *, agent_request_bound: bool = False, allow_agent_ancestor: bool = False
) -> dict[str, Any]:
    """Verify the caller is the user's host terminal, not a guarded session or an agent."""
    violation = host_terminal_violation(
        config.start_pid, agent_request_bound=agent_request_bound, allow_agent_ancestor=allow_agent_ancestor
    )
    if violation is not None:
        raise GovernanceError(
            "UNTRUSTED_CALLER_CONTEXT",
            f"host-only operation refused: {violation}",
            recovery_state="REQUIRES_HOST_TRUSTED_ENTRYPOINT",
            next_steps=[
                "Run this command from your own terminal (not from an agent session, a Claude `!` "
                "command, or a sandboxed/floored shell).",
            ],
        )
    try:
        active = rw.find_matching_ancestor_session(config.storage, start_pid=config.start_pid)
    except rw.WorkspaceError as exc:
        raise GovernanceError(
            "UNTRUSTED_CALLER_CONTEXT",
            f"caller session lineage check failed ({exc.code}): {exc.reason}",
        ) from exc
    if active is not None:
        raise GovernanceError(
            "UNTRUSTED_CALLER_CONTEXT",
            f"host-trusted governance/delivery operation is forbidden inside active guarded session "
            f"{active.get('session_id')!r} (mode={active.get('session_mode', 'research-workspace')!r})",
            recovery_state="REQUIRES_HOST_TRUSTED_ENTRYPOINT",
            next_steps=[
                "Exit the guarded agent session and run this command from a host-trusted terminal.",
            ],
        )
    ident = rw.current_process_identity()
    try:
        exe_real = os.path.realpath(f"/proc/{ident['pid']}/exe")
    except OSError:
        exe_real = ""
    return {
        **ident,
        "uid": os.getuid(),
        "exe_realpath": exe_real,
    }


def _check_rclone_available(config: GovernanceConfig) -> tuple[bool, str | None]:
    if config.rclone_available_check is not None:
        return config.rclone_available_check()
    if config.storage.rclone_runner is not None:
        return True, "<injected-rclone-runner>"
    try:
        return True, rw._rclone_bin(config.storage)
    except rw.WorkspaceError:
        return False, None


def _run_wc_describe(path: Path, config: GovernanceConfig) -> dict[str, Any]:
    if config.wc_describe_runner is not None:
        return config.wc_describe_runner(path)
    wc_bin = rw._wc_bin(config.storage)
    proc = subprocess.run(
        [wc_bin, "writer-session", "describe", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise GovernanceError(
            "WC_DESCRIBE_FAILED",
            f"worktree-controller describe failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[:240]}",
        )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise GovernanceError("WC_DESCRIBE_FAILED", f"invalid JSON from worktree-controller: {exc}") from exc
    decision = payload.get("decision")
    if not isinstance(decision, dict):
        raise GovernanceError("WC_DESCRIBE_FAILED", "missing decision in worktree-controller describe output")
    return decision


def _run_wc_host_check(path: Path, config: GovernanceConfig) -> dict[str, Any] | None:
    """Run Controller `writer-session host-check` to authenticate an active managed-worktree holder."""
    if config.wc_host_check_runner is not None:
        res = config.wc_host_check_runner(path)
        return res if isinstance(res, dict) else None
    try:
        wc_bin = rw._wc_bin(config.storage)
    except rw.WorkspaceError:
        return None
    proc = subprocess.run(
        [wc_bin, "writer-session", "host-check", str(path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    raw = (proc.stdout or "").strip()
    if not raw:
        return None
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    payload.setdefault("_returncode", proc.returncode)
    return payload


def _build_correlation_refs(
    *,
    source_mode: str,
    allocation_id: str | None = None,
    task_key: str | None = None,
    authority_key: str | None = None,
    worktree_path: str | None = None,
    lease_id: str | None = None,
    drive_grant_id: str | None = None,
    drive_grant_sha256: str | None = None,
    target_folder_id: str | None = None,
) -> dict[str, Any]:
    """Build standard cross-subsystem ``correlation_refs`` (research/read-only ALWAYS sets wc_ref=None)."""
    wc_ref: dict[str, Any] | None = None
    if source_mode == "managed-worktree" and (allocation_id or worktree_path):
        wc_ref = {
            "allocation_id": allocation_id,
            "task_key": task_key,
            "authority_key": authority_key,
            "worktree_path": worktree_path,
            "lease_id": lease_id,
        }
    dg_ref: dict[str, Any] | None = None
    if drive_grant_id or drive_grant_sha256 or target_folder_id:
        dg_ref = {
            "grant_id": drive_grant_id,
            "grant_sha256": drive_grant_sha256,
            "target_folder_id": target_folder_id,
        }
    return {
        "wc_ref": wc_ref,
        "drive_grant_ref": dg_ref,
    }


def _run_wc_status(repo_path: Path, config: GovernanceConfig) -> dict[str, Any] | None:
    if config.wc_status_runner is not None:
        return config.wc_status_runner(repo_path)
    try:
        wc_bin = rw._wc_bin(config.storage)
    except rw.WorkspaceError:
        return None
    proc = subprocess.run(
        [wc_bin, "status", "--repo", str(repo_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _run_wc_integration_queue(repo_path: Path, config: GovernanceConfig) -> list[dict[str, Any]]:
    """Query `worktree-controller integration-queue --repo <repo> --all --json` for queued intents."""
    raw_payload: Any = None
    if config.wc_integration_queue_runner is not None:
        raw_payload = config.wc_integration_queue_runner(repo_path)
    else:
        try:
            wc_bin = rw._wc_bin(config.storage)
        except rw.WorkspaceError:
            return []
        proc = subprocess.run(
            [wc_bin, "integration-queue", "--repo", str(repo_path), "--all", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return []
        try:
            raw_payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return []

    if isinstance(raw_payload, list):
        return [row for row in raw_payload if isinstance(row, dict)]
    if isinstance(raw_payload, dict):
        containers: list[dict[str, Any]] = [raw_payload]
        if isinstance(raw_payload.get("decision"), dict):
            containers.append(raw_payload["decision"])
        for container in containers:
            for key in ("intents", "items", "queue", "integration_intents"):
                val = container.get(key)
                if isinstance(val, list):
                    return [row for row in val if isinstance(row, dict)]
    return []


def _normalize_integration_intent_summary(row: dict[str, Any]) -> dict[str, Any]:
    """Extract canonical integration_intent summary fields while preserving original row keys."""
    summary: dict[str, Any] = dict(row)
    intent_id = row.get("intent_id") or row.get("id")
    status = row.get("status") or row.get("state")
    authority_key = row.get("authority_key")
    summary["intent_id"] = str(intent_id) if intent_id is not None else None
    summary["status"] = str(status) if status is not None else None
    summary["authority_key"] = str(authority_key) if authority_key is not None else None
    return summary


def _run_wc_resume(
    repo_path: Path,
    worktree_path: Path,
    expected_record_version: int,
    owner: str,
    config: GovernanceConfig,
) -> dict[str, Any]:
    if config.wc_resume_runner is not None:
        return config.wc_resume_runner(repo_path, worktree_path, expected_record_version, owner)
    wc_bin = rw._wc_bin(config.storage)
    proc = subprocess.run(
        [
            wc_bin,
            "resume",
            "--repo",
            str(repo_path),
            "--path",
            str(worktree_path),
            "--expected-record-version",
            str(expected_record_version),
            "--owner",
            owner,
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise GovernanceError(
            "WC_RESUME_FAILED",
            f"worktree-controller resume failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[:240]}",
        )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise GovernanceError("WC_RESUME_FAILED", f"invalid JSON from worktree-controller resume: {exc}") from exc
    if not isinstance(payload, dict):
        raise GovernanceError("WC_RESUME_FAILED", "unexpected worktree-controller resume response")
    return payload


def _resolve_git_head_oid(repo_path: Path, ref: str = "HEAD") -> str:
    git_env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0")
    proc = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-C", str(repo_path), "rev-parse", "--verify", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
        env=git_env,
        check=False,
    )
    if proc.returncode != 0:
        raise GovernanceError(
            "GIT_REF_UNRESOLVED",
            f"cannot resolve git ref {ref!r} in {repo_path}: {proc.stderr.strip()}",
        )
    oid = proc.stdout.strip()
    if not rw._HEX40_RE.fullmatch(oid):
        raise GovernanceError("GIT_REF_UNRESOLVED", f"invalid git OID {oid!r} in {repo_path}")
    return oid


# ---------------------------------------------------------------------------
# Cross-Client Compatibility Matrix
# ---------------------------------------------------------------------------


def client_compatibility_matrix(governance_root: Path | None = None) -> dict[str, dict[str, Any]]:
    """Authoritative cross-client capability & trust-tier matrix."""
    from .client_adapters import accepted_codex_version

    codex_ready = bool(accepted_codex_version(governance_root))
    return {
        "agy": {
            "client_id": "agy",
            "trust_tier": "trusted_cooperative_fence",
            "research_workspace_launch": "supported",
            "canonical_readonly_launch": "supported",
            "managed_worktree_launch": "supported",
            "nexus_coordination_write": "supported_via_managed_worktree",
            "artifact_delivery_bridge": "supported",
            "required_hook": "~/.gemini/config/hooks.json (research-workspace-guard, matcher='*')",
            "notes": (
                "Trusted AGY 1.5.x cooperative fence (PreToolUse guard + 0400 --settings + "
                "Model-Only CONNECT proxy) + /usr/bin/bwrap inner kernel sandbox; Nexus coordination "
                "writes supported via whole-session managed-worktree topology with explicit run_id."
            ),
        },
        "codex": {
            "client_id": "codex",
            "trust_tier": "trusted_pending_acceptance",
            "research_workspace_launch": "supported" if codex_ready else "pending_acceptance",
            "canonical_readonly_launch": "pending_acceptance",
            "managed_worktree_launch": "supported",
            "nexus_coordination_write": "supported_via_managed_worktree",
            "artifact_delivery_bridge": "host_only_managed_worktree",
            "required_hook": "~/.codex/hooks.json (managed-worktree); session-managed research hook and outer bwrap",
            "notes": (
                "Managed worktree and Nexus coordination supported via worktree-session; research "
                "requires host acceptance of the outer bwrap profile. Canonical-readonly is pending."
            ),
        },
        "claude": {
            "client_id": "claude",
            "trust_tier": "trusted_pending_acceptance",
            "research_workspace_launch": "pending_acceptance",
            "canonical_readonly_launch": "pending_acceptance",
            "managed_worktree_launch": "supported",
            "nexus_coordination_write": "supported_via_managed_worktree",
            "artifact_delivery_bridge": "host_only_managed_worktree",
            "required_hook": "~/.claude/settings.json (claude-worktree-hook; research guard not yet accepted)",
            "notes": (
                "Managed worktree and Nexus coordination supported via worktree-session; isolated "
                "research-workspace and guarded canonical-readonly launches remain disabled until independent acceptance."
            ),
        },
        "grok": {
            "client_id": "grok",
            "trust_tier": "trusted_pending_acceptance",
            "research_workspace_launch": "pending_acceptance",
            "canonical_readonly_launch": "pending_acceptance",
            "managed_worktree_launch": "supported",
            "nexus_coordination_write": "supported_via_managed_worktree",
            "artifact_delivery_bridge": "host_only_managed_worktree",
            "required_hook": "~/.grok/hooks/worktree-controller.json (research guard not yet accepted)",
            "notes": (
                "Managed worktree and Nexus coordination supported via worktree-session; isolated "
                "research-workspace and guarded canonical-readonly launches remain disabled until independent acceptance."
            ),
        },
        "qoder-cn": {
            "client_id": "qoder-cn",
            "trust_tier": "untrusted_isolated_forbidden",
            "research_workspace_launch": "forbidden",
            "canonical_readonly_launch": "forbidden",
            "managed_worktree_launch": "forbidden",
            "nexus_coordination_write": "forbidden",
            "artifact_delivery_bridge": "forbidden",
            "required_hook": "separate minimal untrusted executor isolation only",
            "notes": (
                "Untrusted executor strictly forbidden from trusted client modes, research workspaces, "
                "Nexus coordination writes, and controlled Drive delivery (zero privilege expansion)."
            ),
        },
    }


def evaluate_client_mode_support(client_id: str, mode: str, governance_root: Path | None = None) -> dict[str, Any]:
    matrix = client_compatibility_matrix(governance_root)
    entry = matrix.get(client_id)
    if entry is None or entry["trust_tier"] == "untrusted_isolated_forbidden":
        return {
            "client_id": client_id,
            "mode": mode,
            "allowed": False,
            "status": "forbidden",
            "trust_tier": "untrusted_isolated_forbidden",
            "artifact_delivery_bridge": "forbidden",
            "code": "CLIENT_FORBIDDEN",
            "reason": f"client {client_id!r} is strictly forbidden by agent-session policy",
        }
    key_map = {
        "research-workspace": ("research_workspace_launch", "CLIENT_UNSUPPORTED_FOR_RESEARCH_LAUNCH"),
        "canonical-readonly": ("canonical_readonly_launch", "CLIENT_UNSUPPORTED_FOR_CANONICAL_LAUNCH"),
        "managed-worktree": ("managed_worktree_launch", "CLIENT_UNSUPPORTED_FOR_WORKTREE_LAUNCH"),
    }
    cap_key, refuse_code = key_map[mode]
    status = str(entry[cap_key])
    allowed = status == "supported"
    return {
        "client_id": client_id,
        "mode": mode,
        "allowed": allowed,
        "status": status,
        "trust_tier": entry["trust_tier"],
        "artifact_delivery_bridge": entry["artifact_delivery_bridge"],
        "code": None if allowed else refuse_code,
        "reason": None
        if allowed
        else f"client {client_id!r} is {status!r} for mode {mode!r}; unaccepted clients stay disabled",
    }


# ---------------------------------------------------------------------------
# Reusable Scoped Drive Target Grant Registry (drive-grant/v1)
# ---------------------------------------------------------------------------


def _grants_dir(gov_root: Path) -> Path:
    return gov_root / "grants"


def _grant_path(gov_root: Path, grant_id: str) -> Path:
    gid = _validate_gov_id(grant_id, field_name="grant_id", code="INVALID_DRIVE_GRANT")
    return _grants_dir(gov_root) / f"{gid}.json"


def _grant_audit_path(gov_root: Path) -> Path:
    return _grants_dir(gov_root) / "audit.jsonl"


def _grant_lock_path(gov_root: Path) -> Path:
    return _grants_dir(gov_root) / "grants.lock"


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DRIVE_GRANT_QUOTA_SCOPE = "per_delivery"


def _normalize_grant_allowed_clients(allowed_clients: list[str] | None) -> list[str] | None:
    if allowed_clients is None:
        return None
    if not isinstance(allowed_clients, list) or not allowed_clients:
        raise GovernanceError("INVALID_DRIVE_GRANT", "allowed_clients must be a non-empty list when specified")
    out: list[str] = []
    for raw in allowed_clients:
        if not isinstance(raw, str) or not raw.strip():
            raise GovernanceError("INVALID_DRIVE_GRANT", f"invalid client in allowed_clients: {raw!r}")
        cid = raw.strip().lower()
        if cid in rw.FORBIDDEN_CLIENTS or cid not in rw.ALLOWED_CLIENTS:
            raise GovernanceError(
                "INVALID_DRIVE_GRANT",
                f"unsupported or forbidden client {cid!r} in drive grant allowed_clients",
            )
        if cid not in out:
            out.append(cid)
    return sorted(out)


def _normalize_grant_allowed_source_roots(
    allowed_source_roots: list[str] | None,
    *,
    extra_forbidden_roots: tuple[Path, ...] = (),
) -> list[str] | None:
    if allowed_source_roots is None:
        return None
    if not isinstance(allowed_source_roots, list) or not allowed_source_roots:
        raise GovernanceError("INVALID_DRIVE_GRANT", "allowed_source_roots must be a non-empty list when specified")
    out: list[str] = []
    for raw in allowed_source_roots:
        if not isinstance(raw, str) or not raw.strip() or _has_control_or_shell_meta(raw):
            raise GovernanceError("INVALID_DRIVE_GRANT", f"invalid source root in drive grant: {raw!r}")
        rp = Path(os.path.expanduser(raw.strip())).resolve(strict=False)
        if not rp.is_absolute() or rp == Path("/"):
            raise GovernanceError("INVALID_DRIVE_GRANT", f"drive grant source root must be non-root absolute: {raw!r}")
        if is_protected_or_sensitive_path(rp, extra_forbidden_roots=extra_forbidden_roots):
            raise GovernanceError("SENSITIVE_CONTENT_BLOCKED", f"protected/sensitive path forbidden as grant source root: {rp}")
        rstr = str(rp)
        if rstr not in out:
            out.append(rstr)
    return sorted(out)


def _normalize_grant_task_id_patterns(allowed_task_id_patterns: list[str] | None) -> list[str] | None:
    if allowed_task_id_patterns is None:
        return None
    if not isinstance(allowed_task_id_patterns, list) or not allowed_task_id_patterns:
        raise GovernanceError("INVALID_DRIVE_GRANT", "allowed_task_id_patterns must be a non-empty list when specified")
    out: list[str] = []
    for raw in allowed_task_id_patterns:
        if not isinstance(raw, str) or not raw.strip():
            raise GovernanceError("INVALID_DRIVE_GRANT", f"empty regex in allowed_task_id_patterns: {raw!r}")
        pat = raw.strip()
        try:
            re.compile(pat)
        except re.error as exc:
            raise GovernanceError("INVALID_DRIVE_GRANT", f"invalid regex {pat!r} in allowed_task_id_patterns: {exc}") from exc
        if pat not in out:
            out.append(pat)
    return out


def _normalize_grant_pinned_source_file(
    pinned_source_file: dict[str, Any] | None,
    *,
    max_file_bytes: int,
    max_total_bytes: int,
    extra_forbidden_roots: tuple[Path, ...] = (),
) -> dict[str, Any] | None:
    if pinned_source_file is None:
        return None
    if not isinstance(pinned_source_file, dict):
        raise GovernanceError("INVALID_DRIVE_GRANT", "pinned_source_file must be an object")
    raw_path = pinned_source_file.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip() or _has_control_or_shell_meta(raw_path):
        raise GovernanceError("INVALID_DRIVE_GRANT", "pinned_source_file.path must be a clean file path")
    resolved = Path(os.path.expanduser(raw_path.strip())).resolve(strict=False)
    if not resolved.is_absolute() or resolved == Path("/") or ".git" in resolved.parts:
        raise GovernanceError("INVALID_DRIVE_GRANT", f"pinned_source_file.path is invalid: {raw_path!r}")
    if is_protected_or_sensitive_path(resolved, extra_forbidden_roots=extra_forbidden_roots):
        raise GovernanceError("SENSITIVE_CONTENT_BLOCKED", f"pinned_source_file.path is protected/sensitive: {resolved}")
    raw_sha = str(pinned_source_file.get("sha256") or "").strip().lower()
    if not _SHA256_HEX_RE.fullmatch(raw_sha):
        raise GovernanceError("INVALID_DRIVE_GRANT", "pinned_source_file.sha256 must be a 64-char lowercase hex digest")
    raw_size = pinned_source_file.get("size_bytes")
    if type(raw_size) is not int or raw_size < 0:
        raise GovernanceError("INVALID_DRIVE_GRANT", "pinned_source_file.size_bytes must be a non-negative integer")
    if raw_size > max_file_bytes or raw_size > max_total_bytes:
        raise GovernanceError(
            "INVALID_DRIVE_GRANT",
            f"pinned_source_file.size_bytes ({raw_size}) exceeds grant byte limits ({max_file_bytes}/{max_total_bytes})",
        )
    single_use = pinned_source_file.get("single_use", True)
    if not isinstance(single_use, bool):
        raise GovernanceError("INVALID_DRIVE_GRANT", "pinned_source_file.single_use must be a boolean")
    return {
        "path": str(resolved),
        "sha256": raw_sha,
        "size_bytes": raw_size,
        "single_use": single_use,
    }


def register_drive_grant(
    config: GovernanceConfig,
    *,
    grant_id: str,
    prefix: str,
    folder_id: str,
    access: str = "write",
    read_files: list[str] | None = None,
    single_use_read: bool = False,
    allowed_modes: list[str] | None = None,
    allowed_clients: list[str] | None = None,
    allowed_source_roots: list[str] | None = None,
    allow_task_outbox: bool = True,
    allowed_task_id_patterns: list[str] | None = None,
    pinned_source_file: dict[str, Any] | None = None,
    max_file_bytes: int = rw.DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = rw.DEFAULT_MAX_TOTAL_BYTES,
    note: str = "",
) -> dict[str, Any]:
    """Register an HMAC-signed reusable scoped Drive target grant pinned to exact Folder ID."""
    caller = _ensure_trusted_host_caller(config, allow_agent_ancestor=(access == "read"))
    gid = _validate_gov_id(grant_id, field_name="grant_id", code="INVALID_DRIVE_GRANT")
    modes = list(allowed_modes) if allowed_modes else list(DELIVERY_SOURCE_MODES)
    invalid_modes = [m for m in modes if m not in DELIVERY_SOURCE_MODES]
    if not modes or invalid_modes:
        raise GovernanceError(
            "INVALID_DRIVE_GRANT",
            f"unsupported allowed_modes for Drive grant: {invalid_modes!r}",
        )
    if not folder_id or not folder_id.strip():
        raise GovernanceError(
            "INVALID_DRIVE_GRANT",
            "--folder-id is required to pin reusable Drive grant to a real Folder ID",
        )
    try:
        built = rw._build_drive_grant(
            prefix,
            explicit_folder_id=folder_id,
            config=config.storage,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
        )
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc
    assert built is not None

    extra_forbidden = (config.governance_root, config.storage.state_root)
    norm_clients = _normalize_grant_allowed_clients(allowed_clients)
    norm_roots = _normalize_grant_allowed_source_roots(
        allowed_source_roots, extra_forbidden_roots=extra_forbidden
    )
    norm_task_patterns = _normalize_grant_task_id_patterns(allowed_task_id_patterns)
    norm_pin = _normalize_grant_pinned_source_file(
        pinned_source_file,
        max_file_bytes=int(built["max_file_bytes"]),
        max_total_bytes=int(built["max_total_bytes"]),
        extra_forbidden_roots=extra_forbidden,
    )

    grant_body: dict[str, Any] = {
        **built,
        "allowed_modes": sorted(set(modes)),
        "quota_scope": DRIVE_GRANT_QUOTA_SCOPE,
    }
    if access not in {"read", "write"}:
        raise GovernanceError("INVALID_DRIVE_GRANT", "access must be read or write")
    if access == "read":
        if norm_pin or norm_roots or not allow_task_outbox:
            raise GovernanceError("INVALID_DRIVE_GRANT", "source constraints apply only to write grants")
        grant_body["quota_scope"] = "per_fetch"
        grant_body["access"] = "read"
        grant_body["single_use"] = single_use_read
        locations = {}
        for location in read_files or []:
            parent, _, file_id = location.partition("/")
            if not all(rw._VALID_FOLDER_ID_RE.fullmatch(v) and v not in rw.HARD_DENIED_DRIVE_TOKENS for v in (parent, file_id)):
                raise GovernanceError("INVALID_DRIVE_GRANT", "--read-file requires PARENT_ID/FILE_ID")
            locations[file_id] = parent
        grant_body["read_files"] = locations
    elif read_files or single_use_read:
        raise GovernanceError("INVALID_DRIVE_GRANT", "read file scopes require read access")
    if norm_clients is not None:
        grant_body["allowed_clients"] = norm_clients
    if norm_roots is not None:
        grant_body["allowed_source_roots"] = norm_roots
        grant_body["allow_task_outbox"] = bool(allow_task_outbox)
    elif not allow_task_outbox:
        grant_body["allow_task_outbox"] = False
    if norm_task_patterns is not None:
        grant_body["allowed_task_id_patterns"] = norm_task_patterns
    if norm_pin is not None:
        grant_body["pinned_source_file"] = norm_pin
    grant_sha = rw.compute_grant_sha256(grant_body)

    key = _ensure_gov_key(config.governance_root)
    gpath = _grant_path(config.governance_root, gid)
    now = rw._now_iso()
    with rw._file_lock(_grant_lock_path(config.governance_root)):
        if gpath.exists() or gpath.is_symlink():
            raise GovernanceError(
                "DRIVE_GRANT_ALREADY_EXISTS",
                f"Drive grant {gid!r} is already registered; revoke or use a new grant_id",
            )
        record: dict[str, Any] = {
            "schema_version": GOVERNANCE_SCHEMA_VERSION,
            "contract": DRIVE_GRANT_CONTRACT,
            "grant_id": gid,
            "owner_uid": os.getuid(),
            "status": "ACTIVE",
            "created_at": now,
            "updated_at": now,
            "created_by_pid": caller["pid"],
            "note": note,
            "grant": grant_body,
            "grant_sha256": grant_sha,
        }
        record["grant_mac"] = _compute_record_mac(key, record, "grant_mac")
        rw._atomic_write_json(gpath, record)
        _append_gov_audit(
            _grant_audit_path(config.governance_root),
            key,
            {
                "at": now,
                "event": "drive_grant_register",
                "grant_id": gid,
                "remote": built["remote"],
                "allowed_prefix": built["allowed_prefix"],
                "target_folder_id": built["target_folder_id"],
                "allowed_modes": grant_body["allowed_modes"],
                "allowed_clients": norm_clients,
                "allowed_source_roots": norm_roots,
                "allow_task_outbox": bool(allow_task_outbox),
                "allowed_task_id_patterns": norm_task_patterns,
                "pinned_source_file": norm_pin,
                "quota_scope": grant_body["quota_scope"],
                "grant_sha256": grant_sha,
            },
        )
    return {"ok": True, "command": "grant.register", "grant": record}


def load_and_verify_drive_grant(
    config: GovernanceConfig,
    grant_id: str,
    *,
    require_active: bool = True,
    access: str | None = None,
) -> dict[str, Any]:
    """Load and cryptographically verify a persisted ``drive-grant/v1`` record."""
    gid = _validate_gov_id(grant_id, field_name="grant_id", code="INVALID_DRIVE_GRANT")
    try:
        key = rw.read_authority_key(config.governance_root)
        record = rw._read_json_safe(
            _grant_path(config.governance_root, gid),
            missing_code="DRIVE_GRANT_NOT_FOUND",
            unsafe_code="GRANT_AUTH_INVALID",
            corrupt_code="GRANT_AUTH_INVALID",
        )
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc

    if (
        record.get("contract") != DRIVE_GRANT_CONTRACT
        or record.get("schema_version") != GOVERNANCE_SCHEMA_VERSION
        or record.get("grant_id") != gid
        or record.get("owner_uid") != os.getuid()
    ):
        raise GovernanceError("GRANT_AUTH_INVALID", f"Drive grant metadata/UID invalid: {gid!r}")
    grant = record.get("grant")
    if not isinstance(grant, dict):
        raise GovernanceError("GRANT_AUTH_INVALID", f"Drive grant body missing: {gid!r}")
    if record.get("grant_sha256") != rw.compute_grant_sha256(grant):
        raise GovernanceError("GRANT_INTEGRITY_VIOLATION", f"Drive grant digest mismatch: {gid!r}")
    stored_mac = record.get("grant_mac")
    expected_mac = _compute_record_mac(key, record, "grant_mac")
    if not isinstance(stored_mac, str) or not hmac.compare_digest(stored_mac, expected_mac):
        raise GovernanceError("GRANT_AUTH_INVALID", f"Drive grant HMAC verification failed: {gid!r}")
    target_fid = str(grant.get("target_folder_id") or "")
    if not target_fid or target_fid in rw.HARD_DENIED_DRIVE_TOKENS:
        raise GovernanceError(
            "DRIVE_PROTECTED_TARGET_DENIED",
            f"Drive grant {gid!r} references forbidden folder ID",
        )
    if require_active and record.get("status") != "ACTIVE":
        raise GovernanceError(
            "DRIVE_GRANT_REVOKED",
            f"Drive grant {gid!r} is not ACTIVE (status={record.get('status')!r})",
        )
    if access is not None and grant.get("access", "write") != access:
        raise GovernanceError("DRIVE_GRANT_ACCESS_DENIED", f"Drive grant {gid!r} does not authorize {access}")
    # Validate optional machine-executable constraint schemas if present (never mutating legacy grants).
    if "allowed_clients" in grant and grant["allowed_clients"] is not None:
        _normalize_grant_allowed_clients(grant["allowed_clients"])
    if "allowed_source_roots" in grant and grant["allowed_source_roots"] is not None:
        _normalize_grant_allowed_source_roots(grant["allowed_source_roots"])
    if "allow_task_outbox" in grant and not isinstance(grant["allow_task_outbox"], bool):
        raise GovernanceError("GRANT_AUTH_INVALID", f"Drive grant {gid!r} has invalid allow_task_outbox")
    if "allowed_task_id_patterns" in grant and grant["allowed_task_id_patterns"] is not None:
        _normalize_grant_task_id_patterns(grant["allowed_task_id_patterns"])
    if "pinned_source_file" in grant and grant["pinned_source_file"] is not None:
        _normalize_grant_pinned_source_file(
            grant["pinned_source_file"],
            max_file_bytes=int(grant.get("max_file_bytes", rw.DEFAULT_MAX_FILE_BYTES)),
            max_total_bytes=int(grant.get("max_total_bytes", rw.DEFAULT_MAX_TOTAL_BYTES)),
        )
    return record


def _check_single_use_grant_not_exhausted(
    config: GovernanceConfig,
    *,
    grant_id: str,
    grant_dict: dict[str, Any],
    exclude_delivery_id: str | None = None,
) -> None:
    pin = grant_dict.get("pinned_source_file")
    if not isinstance(pin, dict) or not pin.get("single_use", True):
        return
    for existing in _list_all_deliveries_unchecked(config):
        if existing.get("drive_grant_id") != grant_id:
            continue
        if exclude_delivery_id and str(existing.get("delivery_id") or "") == exclude_delivery_id:
            continue
        if existing.get("status") == "VERIFIED_DELIVERED":
            raise GovernanceError(
                "SINGLE_USE_GRANT_EXHAUSTED",
                f"single-use drive-grant/v1 {grant_id!r} was already consumed by VERIFIED_DELIVERED "
                f"delivery {existing.get('delivery_id')!r}",
            )


def _enforce_drive_grant_constraints(
    config: GovernanceConfig,
    *,
    grant_id: str,
    grant_dict: dict[str, Any],
    principal_type: str,
    client_id: str,
    source_mode: str,
    admitted_task_id: str | None = None,
    task_key: str | None = None,
    source_files: list[dict[str, Any]] | None = None,
    task_outbox_root: Path | None = None,
    exclude_delivery_id: str | None = None,
) -> None:
    """Enforce machine-executable drive-grant/v1 constraints (mode, client, source roots, task patterns, pin)."""
    if source_mode not in set(grant_dict.get("allowed_modes") or []):
        raise GovernanceError(
            "MODE_NOT_ALLOWED_BY_GRANT",
            f"drive-grant/v1 {grant_id!r} does not permit mode {source_mode!r}",
        )

    grant_clients = grant_dict.get("allowed_clients")
    if isinstance(grant_clients, list) and grant_clients:
        norm_cid = str(client_id or "").strip().lower()
        if principal_type != "host_admin" and norm_cid not in set(grant_clients):
            raise GovernanceError(
                "CLIENT_NOT_ALLOWED_BY_GRANT",
                f"drive-grant/v1 {grant_id!r} does not permit client/provider {norm_cid!r} "
                f"(allowed: {grant_clients})",
            )

    task_patterns = grant_dict.get("allowed_task_id_patterns")
    if isinstance(task_patterns, list) and task_patterns:
        candidates = [
            c.strip()
            for c in (admitted_task_id, task_key)
            if isinstance(c, str) and c.strip()
        ]
        if not candidates:
            raise GovernanceError(
                "TASK_NOT_ALLOWED_BY_GRANT",
                f"drive-grant/v1 {grant_id!r} requires a verified task matching {task_patterns!r}; "
                "un-admitted/no-task requests are denied",
            )
        if not any(re.search(pat, cand) for pat in task_patterns for cand in candidates):
            raise GovernanceError(
                "TASK_NOT_ALLOWED_BY_GRANT",
                f"verified task {candidates!r} does not match drive-grant/v1 {grant_id!r} "
                f"allowed_task_id_patterns {task_patterns!r}",
            )

    if source_files is not None:
        grant_roots_raw = grant_dict.get("allowed_source_roots")
        allow_outbox = bool(grant_dict.get("allow_task_outbox", True))
        if isinstance(grant_roots_raw, list) and grant_roots_raw:
            eff_grant_roots = [Path(r).expanduser().resolve(strict=False) for r in grant_roots_raw]
            if allow_outbox and task_outbox_root is not None:
                eff_grant_roots.append(task_outbox_root.resolve(strict=False))
            for fmeta in source_files:
                sp = Path(str(fmeta.get("source_path") or "")).resolve(strict=False)
                _ensure_path_within_roots(
                    sp,
                    eff_grant_roots,
                    code="DELIVER_SOURCE_OUTSIDE_GRANT_SCOPE",
                    label=f"source file (grant {grant_id!r})",
                )
        elif not allow_outbox and task_outbox_root is not None:
            ob_resolved = task_outbox_root.resolve(strict=False)
            for fmeta in source_files:
                sp = Path(str(fmeta.get("source_path") or "")).resolve(strict=False)
                if sp != ob_resolved and sp.is_relative_to(ob_resolved):
                    raise GovernanceError(
                        "DELIVER_SOURCE_OUTSIDE_GRANT_SCOPE",
                        f"drive-grant/v1 {grant_id!r} forbids task outbox delivery (allow_task_outbox=False)",
                    )

        pin = grant_dict.get("pinned_source_file")
        if isinstance(pin, dict):
            if len(source_files) != 1:
                raise GovernanceError(
                    "PINNED_SOURCE_MISMATCH",
                    f"pinned drive-grant/v1 {grant_id!r} requires exactly 1 file (got {len(source_files)})",
                )
            fmeta = source_files[0]
            actual_path = str(Path(str(fmeta.get("source_path") or "")).resolve(strict=False))
            expected_path = str(Path(str(pin["path"])).expanduser().resolve(strict=False))
            actual_sha = str(fmeta.get("sha256") or "").strip().lower()
            actual_size = int(fmeta.get("bytes", -1))
            if (
                actual_path != expected_path
                or actual_sha != str(pin["sha256"]).lower()
                or actual_size != int(pin["size_bytes"])
            ):
                raise GovernanceError(
                    "PINNED_SOURCE_MISMATCH",
                    f"source file does not match pinned_source_file on drive-grant/v1 {grant_id!r} "
                    f"(expected path={expected_path!r}, sha256={pin['sha256']}, bytes={pin['size_bytes']}; "
                    f"got path={actual_path!r}, sha256={actual_sha}, bytes={actual_size})",
                )
            _check_single_use_grant_not_exhausted(
                config,
                grant_id=grant_id,
                grant_dict=grant_dict,
                exclude_delivery_id=exclude_delivery_id,
            )


def list_drive_grants(config: GovernanceConfig) -> dict[str, Any]:
    gdir = _grants_dir(config.governance_root)
    if not gdir.exists():
        return {"ok": True, "command": "grant.list", "grants": []}
    grants: list[dict[str, Any]] = []
    for entry in sorted(gdir.iterdir()):
        if not entry.name.endswith(".json") or entry.name.startswith("."):
            continue
        gid = entry.name.removesuffix(".json")
        grants.append(load_and_verify_drive_grant(config, gid, require_active=False))
    return {"ok": True, "command": "grant.list", "grants": grants}


def revoke_drive_grant(config: GovernanceConfig, grant_id: str, *, reason: str = "") -> dict[str, Any]:
    _ensure_trusted_host_caller(config)
    gid = _validate_gov_id(grant_id, field_name="grant_id", code="INVALID_DRIVE_GRANT")
    key = _read_gov_key(config.governance_root)
    now = rw._now_iso()
    with rw._file_lock(_grant_lock_path(config.governance_root)):
        record = load_and_verify_drive_grant(config, gid, require_active=False)
        record["status"] = "REVOKED"
        record["revoked_at"] = now
        record["revoked_reason"] = reason
        record["updated_at"] = now
        record["grant_mac"] = _compute_record_mac(key, record, "grant_mac")
        rw._atomic_write_json(_grant_path(config.governance_root, gid), record)
        _append_gov_audit(
            _grant_audit_path(config.governance_root),
            key,
            {
                "at": now,
                "event": "drive_grant_revoke",
                "grant_id": gid,
                "reason": reason,
            },
        )
    return {"ok": True, "command": "grant.revoke", "grant": record}


def find_matching_active_drive_grant(
    config: GovernanceConfig,
    *,
    prefix: str,
    folder_id: str | None = None,
    mode: str | None = None,
) -> dict[str, Any] | None:
    """Find an ACTIVE reusable grant matching the exact authorized ``(remote, prefix[, folder_id])``."""
    try:
        remote, norm_prefix = rw._split_and_normalize_drive_target(prefix)
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc
    gdir = _grants_dir(config.governance_root)
    if not gdir.exists():
        return None
    matches: list[dict[str, Any]] = []
    for entry in sorted(gdir.iterdir()):
        if not entry.name.endswith(".json") or entry.name.startswith("."):
            continue
        gid = entry.name.removesuffix(".json")
        rec = load_and_verify_drive_grant(config, gid, require_active=False)
        if rec.get("status") != "ACTIVE":
            continue
        g = rec["grant"]
        if g.get("access", "write") != "write":
            continue
        if g.get("remote") != remote or g.get("allowed_prefix") != norm_prefix:
            continue
        if folder_id is not None and g.get("target_folder_id") != folder_id.strip():
            continue
        if mode is not None and mode not in set(g.get("allowed_modes") or []):
            continue
        matches.append(rec)
    return matches[0] if len(matches) == 1 else None


def _assert_no_revoked_drive_grant_for_target(
    config: GovernanceConfig,
    *,
    remote: str,
    target_folder_id: str,
    prefix: str | None = None,
) -> None:
    """Refuse unlinked/one-off deliveries targeting a (remote, folder_id/prefix) whose registered grants are ALL REVOKED."""
    grants_dir = config.governance_root / "grants"
    key_path = config.governance_root / ".authority.key"
    if not grants_dir.is_dir() or not key_path.is_file():
        return
    listed = list_drive_grants(config)["grants"]
    norm_prefix = prefix.strip().strip("/") if isinstance(prefix, str) and prefix.strip() else None

    def _matches_target(gbody: dict[str, Any]) -> bool:
        if gbody.get("remote") != remote:
            return False
        if gbody.get("target_folder_id") == target_folder_id:
            return True
        if norm_prefix is not None:
            gp = str(gbody.get("allowed_prefix") or "").strip().strip("/")
            if gp and (norm_prefix == gp or norm_prefix.startswith(gp + "/")):
                return True
        return False

    matching = [g for g in listed if g["grant"].get("access", "write") == "write" and _matches_target(g["grant"])]
    if matching and all(g.get("status") != "ACTIVE" for g in matching):
        raise GovernanceError(
            "DRIVE_GRANT_REVOKED",
            f"registered drive-grant/v1 authorization for {remote} target_folder_id={target_folder_id!r} has been REVOKED",
        )


def _resolve_drive_authorization(
    config: GovernanceConfig,
    *,
    mode: str,
    drive_grant_id: str | None = None,
    drive_grant_prefix: str | None = None,
    drive_folder_id: str | None = None,
    destination: str | None = None,
    verify_live: bool = True,
) -> tuple[dict[str, Any], str | None, str | None, str | None]:
    """Resolve and validate Drive target grant & destination.

    Returns ``(drive_grant_dict, grant_id_or_None, norm_destination_or_None, live_check_warning_or_None)``.
    Raises ``GovernanceError`` on any authorization/security violation; returns a non-None
    ``live_check_warning`` only when an already-authorized grant cannot be verified live due
    to transient rclone/network unavailability (enabling ``DEGRADED_DEFERRED`` readiness).
    """
    grant_rec: dict[str, Any] | None = None
    grant_dict: dict[str, Any] | None = None
    resolved_gid: str | None = None

    if drive_grant_id:
        grant_rec = load_and_verify_drive_grant(config, drive_grant_id, require_active=True, access="write")
        grant_dict = dict(grant_rec["grant"])
        resolved_gid = str(grant_rec["grant_id"])
        if mode not in set(grant_dict.get("allowed_modes") or []):
            raise GovernanceError(
                "DRIVE_GRANT_MODE_FORBIDDEN",
                f"Drive grant {resolved_gid!r} does not permit mode {mode!r}",
            )
        if drive_grant_prefix:
            try:
                req_remote, req_pref = rw._split_and_normalize_drive_target(drive_grant_prefix)
            except rw.WorkspaceError as exc:
                raise GovernanceError(exc.code, exc.reason) from exc
            if (req_remote, req_pref) != (grant_dict["remote"], grant_dict["allowed_prefix"]):
                raise GovernanceError(
                    "DRIVE_DESTINATION_OUT_OF_SCOPE",
                    f"--drive-grant-prefix {drive_grant_prefix!r} disagrees with registered grant {resolved_gid!r}",
                )
        if drive_folder_id and drive_folder_id.strip() != grant_dict["target_folder_id"]:
            raise GovernanceError(
                "DRIVE_FOLDER_ID_MISMATCH",
                f"--drive-folder-id {drive_folder_id!r} disagrees with registered grant {resolved_gid!r}",
            )
    elif drive_grant_prefix:
        matched = find_matching_active_drive_grant(
            config,
            prefix=drive_grant_prefix,
            folder_id=drive_folder_id,
            mode=mode,
        )
        if matched is not None:
            grant_rec = matched
            grant_dict = dict(matched["grant"])
            resolved_gid = str(matched["grant_id"])
        else:
            if not drive_folder_id or not drive_folder_id.strip():
                raise GovernanceError(
                    "INVALID_DRIVE_GRANT",
                    "one-off --drive-grant-prefix requires explicit --drive-folder-id (or use a registered --drive-grant-id)",
                )
            if verify_live:
                # Explicit one-off grant requires live folder ID resolution + non-protected validation.
                try:
                    built = rw._build_drive_grant(
                        drive_grant_prefix,
                        explicit_folder_id=drive_folder_id,
                        config=config.storage,
                    )
                except rw.WorkspaceError as exc:
                    raise GovernanceError(exc.code, exc.reason) from exc
                assert built is not None
                grant_dict = {**built, "allowed_modes": [mode]}
            else:
                # Offline/degraded submission with explicit prefix + folder_id (still verified live during execute).
                try:
                    remote_o, prefix_o = rw._split_and_normalize_drive_target(drive_grant_prefix)
                except rw.WorkspaceError as exc:
                    raise GovernanceError(exc.code, exc.reason) from exc
                cleaned_fid = drive_folder_id.strip()
                if cleaned_fid in rw.HARD_DENIED_DRIVE_TOKENS:
                    raise GovernanceError(
                        "DRIVE_PROTECTED_TARGET_DENIED",
                        f"folder ID {cleaned_fid!r} is permanently forbidden",
                    )
                if not rw._VALID_FOLDER_ID_RE.fullmatch(cleaned_fid):
                    raise GovernanceError("INVALID_DRIVE_GRANT", f"invalid --drive-folder-id: {drive_folder_id!r}")
                grant_dict = {
                    "remote": remote_o,
                    "allowed_prefix": prefix_o,
                    "target_folder_id": cleaned_fid,
                    "max_file_bytes": rw.DEFAULT_MAX_FILE_BYTES,
                    "max_total_bytes": rw.DEFAULT_MAX_TOTAL_BYTES,
                    "require_secret_scan": True,
                    "allow_symlinks": False,
                    "allowed_modes": [mode],
                }
            _assert_no_revoked_drive_grant_for_target(
                config,
                remote=str(grant_dict["remote"]),
                target_folder_id=str(grant_dict["target_folder_id"]),
            )
    else:
        raise GovernanceError(
            "DRIVE_DELIVERY_NOT_GRANTED",
            "delivery requires --drive-grant-id or --drive-grant-prefix (with Folder ID)",
        )

    assert grant_dict is not None
    # Validate destination strictly inside grant scope.
    eff_dest = destination or f"{grant_dict['remote']}{grant_dict['allowed_prefix']}"
    try:
        norm_dest, remote, _sub_rel, target_fid = rw._validate_delivery_destination(
            eff_dest, {"drive_delivery_grant": grant_dict}
        )
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc

    live_warning: str | None = None
    if verify_live:
        rclone_ok, _rclone_path = _check_rclone_available(config)
        if not rclone_ok:
            if resolved_gid is not None:
                live_warning = "rclone binary unavailable on host; registered grant retained for deferred delivery"
            else:
                raise GovernanceError("RCLONE_UNAVAILABLE", "rclone binary not found on host")
        else:
            try:
                live_fid = rw._resolve_drive_folder_id(
                    remote, str(grant_dict["allowed_prefix"]), config.storage
                )
            except rw.WorkspaceError as exc:
                if exc.code in {"DRIVE_PROTECTED_TARGET_DENIED", "DRIVE_FOLDER_ID_AMBIGUOUS"}:
                    raise GovernanceError(exc.code, exc.reason) from exc
                if resolved_gid is not None and exc.code == "DRIVE_FOLDER_ID_UNRESOLVED":
                    live_warning = f"live Drive folder verification unavailable: {exc.reason}"
                else:
                    raise GovernanceError(exc.code, exc.reason) from exc
            else:
                if live_fid != target_fid:
                    raise GovernanceError(
                        "DRIVE_FOLDER_ID_MISMATCH",
                        f"live Drive folder ID ({live_fid!r}) does not match authorized grant ({target_fid!r})",
                    )
    return grant_dict, resolved_gid, norm_dest, live_warning


# ---------------------------------------------------------------------------
# Unified Readiness Check & Task Admission (task-admission/v1)
# ---------------------------------------------------------------------------


def _tasks_dir(gov_root: Path) -> Path:
    return gov_root / "tasks"


def _task_path(gov_root: Path, task_id: str) -> Path:
    tid = _validate_gov_id(task_id, field_name="task_id", code="INVALID_TASK_ID")
    return _tasks_dir(gov_root) / f"{tid}.json"


def _task_audit_path(gov_root: Path) -> Path:
    return _tasks_dir(gov_root) / "audit.jsonl"


def _task_lock_path(gov_root: Path) -> Path:
    return _tasks_dir(gov_root) / "tasks.lock"


def _select_task_mode(
    *,
    explicit_mode: str | None,
    needs_repo_write: bool | None,
    needs_compute: bool | None,
    needs_public_data: bool | None,
    needs_repo_read: bool | None,
    workspace_id: str | None,
    path: Path | None,
) -> tuple[str | None, str | None, str | None]:
    """Return ``(selected_mode, error_code, error_reason)`` without guessing on ambiguity."""
    if explicit_mode is not None:
        if explicit_mode not in TASK_MODES:
            return None, "INVALID_MODE", f"unsupported task mode: {explicit_mode!r}"
        if explicit_mode == "canonical-readonly":
            if needs_repo_write:
                return (
                    None,
                    "MODE_CAPABILITY_MISMATCH",
                    "canonical-readonly cannot satisfy repo writes; select managed-worktree",
                )
            if needs_compute or needs_public_data:
                return (
                    None,
                    "MODE_CAPABILITY_MISMATCH",
                    "canonical-readonly does not grant compute or public-data execution; select research-workspace",
                )
        elif explicit_mode == "research-workspace" and needs_repo_write:
            return (
                None,
                "MODE_CAPABILITY_MISMATCH",
                "research-workspace cannot modify Git repositories; select managed-worktree",
            )
        return explicit_mode, None, None

    # Automatic deterministic selection strictly from explicit structured capabilities.
    if needs_repo_write is True:
        return "managed-worktree", None, None
    if needs_compute is True or needs_public_data is True or workspace_id is not None:
        return "research-workspace", None, None
    if (
        needs_repo_read is True
        and needs_repo_write is False
        and needs_compute is False
        and needs_public_data is False
        and path is not None
    ):
        return "canonical-readonly", None, None
    return (
        None,
        "ADMISSION_MODE_AMBIGUOUS",
        "task nature is insufficient to select a safe mode; specify --mode or explicit capability "
        "flags (--needs-repo-write / --needs-compute / --needs-public-data / --needs-repo-read)",
    )


def _resolve_optional_exe(configured: Path | None, default_path: Path, cmd_name: str) -> Path | None:
    if configured is not None:
        return configured if configured.is_file() and os.access(configured, os.X_OK) else None
    if default_path.is_file() and os.access(default_path, os.X_OK):
        return default_path
    found = shutil.which(cmd_name)
    return Path(found) if found else None


def _inspect_agy_worktree_launcher(launcher: Path) -> tuple[bool, str | None]:
    """Verify agy-worktree does not unconditionally force --sandbox inside host-managed linked worktrees."""
    try:
        raw = launcher.read_bytes()[:65536]
    except OSError as exc:
        return False, f"cannot read agy-worktree launcher {launcher}: {exc}"
    text = raw.decode("utf-8", errors="replace")
    # If launcher injects --sandbox, require an explicit host-managed guard so worktree-session
    # holder PID remains visible to writer-session host-check and qp-nexus _hosted_agent().
    if "--sandbox" in text and "CONTROLLER_WRITER_MODE" not in text:
        return (
            False,
            "agy-worktree unconditionally injects --sandbox inside managed linked worktrees, "
            "which isolates PID namespace and breaks writer-session host-check / qp-nexus",
        )
    return True, None


def evaluate_coordination_readiness(
    config: GovernanceConfig,
    *,
    client_id: str,
    selected_mode: str | None,
    dev_admission_ready: bool,
    wc_describe: dict[str, Any] | None = None,
    worktree_path: Path | None = None,
    client_eval: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate pre-launch Nexus coordination readiness without forging live Provider proof.

    Explicitly separates:
      1. Development admission (`dev_admission_ready`),
      2. Managed topology & Controller ACTIVE entitlement (`managed_topology_ready`),
      3. Dynamic Provider `/proc` proof (`provider_identity_verification` = REQUIRES_LIVE_HOSTED_SESSION),
      4. Overall pre-launch Nexus write readiness (`nexus_write_readiness`).
    """
    blockers: list[dict[str, str]] = []
    ceval = client_eval or evaluate_client_mode_support(client_id, selected_mode or "managed-worktree")
    matrix_entry = client_compatibility_matrix().get(client_id) or {}
    coord_cap = str(matrix_entry.get("nexus_coordination_write") or "forbidden")

    if coord_cap == "forbidden":
        blockers.append(
            {
                "code": "CLIENT_COORDINATION_FORBIDDEN",
                "reason": f"client {client_id!r} is strictly forbidden from Nexus coordination writes",
            }
        )
        return {
            "applicable": False,
            "dev_admission_ready": bool(dev_admission_ready),
            "managed_topology_ready": False,
            "provider_identity_verification": "FORBIDDEN",
            "nexus_write_readiness": "BLOCKED",
            "checkout_lifecycle": None,
            "allocation_id": None,
            "owner": None,
            "live_lease_holder": None,
            "blockers": blockers,
            "recommended_launch_topology": None,
            "live_probe_command": None,
        }

    if selected_mode != "managed-worktree":
        return {
            "applicable": False,
            "dev_admission_ready": bool(dev_admission_ready),
            "managed_topology_ready": False,
            "provider_identity_verification": "NOT_APPLICABLE",
            "nexus_write_readiness": "FORBIDDEN_BY_MODE",
            "checkout_lifecycle": None,
            "allocation_id": None,
            "owner": None,
            "live_lease_holder": None,
            "blockers": [
                {
                    "code": "MODE_FORBIDS_COORDINATION_WRITE",
                    "reason": (
                        f"mode {selected_mode!r} does not hold a linked-worktree writer lease; "
                        "use managed-worktree on an ACTIVE linked checkout for Nexus writes"
                    ),
                }
            ],
            "recommended_launch_topology": None,
            "live_probe_command": None,
        }

    ws_bin = _resolve_optional_exe(
        config.worktree_session_bin,
        Path.home() / ".local" / "bin" / "worktree-session",
        "worktree-session",
    )
    if ws_bin is None:
        blockers.append(
            {"code": "WORKTREE_SESSION_UNAVAILABLE", "reason": "worktree-session executable not found"}
        )

    qp_nexus_bin = _resolve_optional_exe(
        config.qp_nexus_bin,
        Path.home() / ".local" / "bin" / "qp-nexus",
        "qp-nexus",
    )
    if qp_nexus_bin is None:
        blockers.append({"code": "QP_NEXUS_UNAVAILABLE", "reason": "qp-nexus executable not found"})

    agy_wt_bin: Path | None = None
    if client_id == "agy":
        agy_wt_bin = _resolve_optional_exe(
            config.agy_worktree_bin,
            Path.home() / "bin" / "agy-worktree",
            "agy-worktree",
        )
        if agy_wt_bin is None:
            blockers.append(
                {"code": "AGY_WORKTREE_UNAVAILABLE", "reason": "agy-worktree launcher executable not found"}
            )
        else:
            ok_launcher, launcher_err = _inspect_agy_worktree_launcher(agy_wt_bin)
            if not ok_launcher:
                blockers.append({"code": "AGY_WORKTREE_SANDBOX_CONFLICT", "reason": str(launcher_err)})

    lifecycle: str | None = None
    allocation_id: str | None = None
    owner: str | None = None
    live_lease_holder: dict[str, Any] | None = None
    if isinstance(wc_describe, dict) and str(wc_describe.get("code") or "") == "WRITER_SESSION_DESCRIBED":
        lifecycle = str(wc_describe.get("lifecycle") or "") or None
        allocation_id = str(wc_describe.get("allocation_id") or "") or None
        owner = str(wc_describe.get("owner") or "") or None
        if lifecycle and lifecycle != "ACTIVE":
            blockers.append(
                {
                    "code": "CHECKOUT_LIFECYCLE_NOT_ACTIVE",
                    "reason": (
                        f"linked worktree lifecycle is {lifecycle!r}; Nexus coordination writes require "
                        "ACTIVE lifecycle (use formal worktree-controller resume for RETAINED checkouts)"
                    ),
                }
            )
        lease = wc_describe.get("lease")
        if isinstance(lease, dict):
            holder = lease.get("holder")
            if isinstance(holder, dict):
                alive = rw.is_process_identity_alive(
                    {
                        "pid": holder.get("pid"),
                        "boot_id": holder.get("boot_id"),
                        "start_ticks": holder.get("start_ticks"),
                    }
                )
                live_lease_holder = {
                    "lease_id": lease.get("lease_id"),
                    "client_id": holder.get("client_id"),
                    "pid": holder.get("pid"),
                    "session_id": holder.get("session_id"),
                    "run_id": holder.get("run_id"),
                    "alive": alive,
                }
                if alive:
                    blockers.append(
                        {
                            "code": "WRITER_LEASE_HELD_BY_LIVE_HOLDER",
                            "reason": (
                                f"worktree lease {lease.get('lease_id')!r} is currently held by live "
                                f"holder pid={holder.get('pid')} (client={holder.get('client_id')!r}); "
                                "refuse preemption"
                            ),
                        }
                    )
    elif not dev_admission_ready:
        blockers.append(
            {
                "code": "DEV_ADMISSION_BLOCKED",
                "reason": "linked worktree development admission is not ready",
            }
        )

    managed_topology_ready = bool(dev_admission_ready and not blockers)
    wt_display = str(worktree_path) if worktree_path is not None else "<linked-worktree>"
    return {
        "applicable": True,
        "dev_admission_ready": bool(dev_admission_ready),
        "managed_topology_ready": managed_topology_ready,
        "provider_identity_verification": "REQUIRES_LIVE_HOSTED_SESSION",
        "nexus_write_readiness": "READY_FOR_LIVE_PROBE" if managed_topology_ready else "BLOCKED",
        "checkout_lifecycle": lifecycle,
        "allocation_id": allocation_id,
        "owner": owner,
        "live_lease_holder": live_lease_holder,
        "binaries": {
            "worktree_session": str(ws_bin) if ws_bin else None,
            "agy_worktree": str(agy_wt_bin) if agy_wt_bin else None,
            "qp_nexus": str(qp_nexus_bin) if qp_nexus_bin else None,
        },
        "blockers": blockers,
        "recommended_launch_topology": (
            f"agent-session --mode managed-worktree --path {wt_display} --client {client_id} -- <client-args>"
        ),
        "live_probe_command": f"agent-session coordination probe --path {wt_display}",
        "client_coordination_support": coord_cap,
        "client_mode_allowed": bool(ceval.get("allowed")),
    }


def evaluate_readiness(
    config: GovernanceConfig,
    *,
    client_id: str = "agy",
    mode: str | None = None,
    needs_repo_write: bool | None = None,
    needs_compute: bool | None = None,
    needs_public_data: bool | None = None,
    needs_repo_read: bool | None = None,
    needs_report_output: bool = False,
    repo_path: Path | None = None,
    repo_ref: str = "HEAD",
    repo_subpath: str = "",
    worktree_path: Path | None = None,
    workspace_id: str | None = None,
    network_profile: str = "offline",
    allow_domains: list[str] | None = None,
    delivery_required: bool = False,
    drive_grant_id: str | None = None,
    drive_grant_prefix: str | None = None,
    drive_folder_id: str | None = None,
    destination: str | None = None,
    memory_bytes: int = rw.DEFAULT_MEMORY_BYTES,
    check_live_drive: bool = True,
    require_coordination_ready: bool = False,
) -> dict[str, Any]:
    """Read-only end-to-end admission & delivery readiness check (zero state mutation)."""
    research_blockers: list[dict[str, str]] = []
    delivery_blockers: list[dict[str, str]] = []
    warnings: list[str] = []

    target_repo = repo_path.expanduser().resolve(strict=False) if repo_path else None
    target_wt = worktree_path.expanduser().resolve(strict=False) if worktree_path else None
    selected_mode, mode_err_code, mode_err_reason = _select_task_mode(
        explicit_mode=mode,
        needs_repo_write=needs_repo_write,
        needs_compute=needs_compute,
        needs_public_data=needs_public_data,
        needs_repo_read=needs_repo_read,
        workspace_id=workspace_id,
        path=target_wt or target_repo,
    )
    if selected_mode is None:
        research_blockers.append({"code": mode_err_code or "ADMISSION_MODE_AMBIGUOUS", "reason": mode_err_reason or ""})

    # 1. Client capability check (never silently enable unaccepted or forbidden clients).
    client_eval = (
        evaluate_client_mode_support(client_id, selected_mode, config.governance_root)
        if selected_mode is not None
        else evaluate_client_mode_support(client_id, "research-workspace", config.governance_root)
    )
    if not client_eval["allowed"]:
        research_blockers.append(
            {"code": str(client_eval["code"]), "reason": str(client_eval["reason"])}
        )

    if client_id == "codex" and selected_mode == "research-workspace" and client_eval["allowed"]:
        from .client_adapters import accepted_codex_version

        if not accepted_codex_version(config.governance_root, network_profile):
            research_blockers.append({"code": "CODEX_RESEARCH_GUARD_UNAVAILABLE", "reason": f"{network_profile} awaits host acceptance"})

    # 2. Isolation & hook readiness (fail-closed if bwrap or AGY guard hook is broken).
    isolation_checks: dict[str, Any] = {"bwrap_ok": None, "agy_preflight_ok": None}
    if selected_mode == "research-workspace":
        try:
            rw.verify_bwrap(config.storage)
            isolation_checks["bwrap_ok"] = True
        except rw.WorkspaceError as exc:
            isolation_checks["bwrap_ok"] = False
            research_blockers.append({"code": exc.code, "reason": exc.reason})

    if selected_mode in {"research-workspace", "canonical-readonly"} and client_id == "agy":
        if config.agy_preflight_runner is not None:
            try:
                pf = config.agy_preflight_runner()
                isolation_checks["agy_preflight_ok"] = True
                isolation_checks["agy_preflight"] = pf
            except Exception as exc:
                isolation_checks["agy_preflight_ok"] = False
                code = getattr(exc, "code", "AGY_PREFLIGHT_FAILED")
                reason = getattr(exc, "reason", str(exc))
                research_blockers.append({"code": str(code), "reason": str(reason)})
        else:
            from agent_toolchain import agent_session as _as

            pf_work_dir: Path | None = None
            pf_ro_dir: Path | None = None
            if selected_mode == "research-workspace" and workspace_id is not None:
                with suppress(rw.WorkspaceError):
                    _ws_d, _ws_m, _ws_a, _ws_l = rw._workspace_paths(config.storage.state_root, workspace_id)
                    if _ws_m.exists():
                        _existing_ws, _wk, _mp, _ap2, _lp2 = rw.load_and_verify_workspace(
                            config.storage, workspace_id, verify_readonly_snapshot=False
                        )
                        pf_work_dir = Path(_existing_ws["work_dir"])
                        pf_ro_dir = Path(_existing_ws["readonly_dir"])
            try:
                pf = _as.verify_agy_research_preflight(
                    _as.SessionLaunchConfig(storage=config.storage),
                    work_dir=pf_work_dir,
                    readonly_dir=pf_ro_dir,
                )
                isolation_checks["agy_preflight_ok"] = True
                isolation_checks["agy_preflight"] = pf
            except _as.SessionError as exc:
                isolation_checks["agy_preflight_ok"] = False
                research_blockers.append({"code": exc.code, "reason": exc.reason})

    # 3. Repository / worktree / workspace scope checks.
    repo_scope: dict[str, Any] = {
        "repo_path": str(target_repo) if target_repo else None,
        "repo_ref": repo_ref if target_repo else None,
        "commit_oid": None,
        "subpath": repo_subpath.strip().strip("/"),
        "inspection_mode": None,
        "worktree_path": str(target_wt) if target_wt else None,
        "allocation_id": None,
        "checkout_kind": None,
        "canonical_protected": None,
    }
    wc_desc_observed: dict[str, Any] | None = None
    if selected_mode == "managed-worktree":
        wt_candidate = target_wt or target_repo
        if wt_candidate is None or not wt_candidate.is_dir():
            research_blockers.append(
                {"code": "INVALID_PATH", "reason": "managed-worktree requires an existing linked worktree --path"}
            )
        else:
            try:
                desc = _run_wc_describe(wt_candidate, config)
            except GovernanceError as exc:
                research_blockers.append({"code": exc.code, "reason": exc.reason})
            else:
                wc_desc_observed = desc
                dcode = str(desc.get("code") or "")
                role = str(desc.get("role") or "")
                same_can = bool(
                    desc.get("repository_path")
                    and desc.get("worktree_path")
                    and str(desc.get("repository_path")) == str(desc.get("worktree_path"))
                )
                if dcode == "OUTSIDE_CONTROLLER_GOVERNANCE":
                    research_blockers.append(
                        {
                            "code": "NOT_A_MANAGED_WORKTREE",
                            "reason": f"path is outside Controller governance: {wt_candidate}",
                        }
                    )
                elif (
                    role in {"canonical", "control-plane"}
                    or desc.get("canonical_protected") is True
                    or dcode == "BLOCK_CANONICAL"
                    or same_can
                ):
                    research_blockers.append(
                        {
                            "code": "CANONICAL_WRITE_FORBIDDEN",
                            "reason": f"refusing managed-worktree admission on protected canonical checkout: {wt_candidate}",
                        }
                    )
                elif dcode != "WRITER_SESSION_DESCRIBED":
                    research_blockers.append(
                        {
                            "code": "WORKTREE_NOT_ELIGIBLE",
                            "reason": f"worktree-controller did not confirm linked worktree eligibility (code={dcode!r})",
                        }
                    )
                else:
                    repo_scope["repo_path"] = str(desc.get("repository_path") or wt_candidate)
                    repo_scope["worktree_path"] = str(wt_candidate.resolve(strict=True))
                    repo_scope["allocation_id"] = desc.get("allocation_id")
                    repo_scope["checkout_kind"] = "linked"
                    repo_scope["canonical_protected"] = False
    elif selected_mode == "canonical-readonly":
        can_candidate = target_repo or target_wt
        if can_candidate is None or not can_candidate.is_dir():
            research_blockers.append(
                {"code": "INVALID_PATH", "reason": "canonical-readonly requires an existing repository --repo/--path"}
            )
        else:
            can_resolved = can_candidate.resolve(strict=True)
            repo_scope["repo_path"] = str(can_resolved)
            repo_scope["checkout_kind"] = "canonical"
            repo_scope["canonical_protected"] = True
            repo_scope["inspection_mode"] = "live_working_tree"
            if repo_ref != "HEAD":
                research_blockers.append(
                    {
                        "code": "CANONICAL_PINNED_REF_REQUIRES_RESEARCH_WORKSPACE",
                        "reason": (
                            f"canonical-readonly inspects live working tree HEAD only; pinned --repo-ref {repo_ref!r} "
                            "requires research-workspace mode (pinned git-export)"
                        ),
                    }
                )
            else:
                try:
                    repo_scope["commit_oid"] = _resolve_git_head_oid(can_resolved, "HEAD")
                except GovernanceError as exc:
                    research_blockers.append({"code": exc.code, "reason": exc.reason})
            sub = repo_scope["subpath"]
            if sub:
                if any(ch in sub for ch in ("\x00", "\r", "\n")) or any(
                    p in {"", ".", "..", ".git"} for p in sub.split("/")
                ):
                    research_blockers.append(
                        {"code": "INVALID_PATH", "reason": f"invalid repo_subpath for canonical-readonly: {repo_subpath!r}"}
                    )
                else:
                    cur_sub = can_resolved
                    sub_ok = True
                    for part in sub.split("/"):
                        cur_sub = cur_sub / part
                        try:
                            cst = cur_sub.lstat()
                        except OSError:
                            research_blockers.append(
                                {
                                    "code": "INVALID_PATH",
                                    "reason": f"repo_subpath does not exist inside canonical checkout: {sub!r}",
                                }
                            )
                            sub_ok = False
                            break
                        if stat.S_ISLNK(cst.st_mode):
                            research_blockers.append(
                                {
                                    "code": "INVALID_PATH",
                                    "reason": f"symlink component refused in repo_subpath: {sub!r}",
                                }
                            )
                            sub_ok = False
                            break
                    if sub_ok:
                        sub_res = cur_sub.resolve(strict=True)
                        if sub_res != can_resolved and not sub_res.is_relative_to(can_resolved):
                            research_blockers.append(
                                {
                                    "code": "INVALID_PATH",
                                    "reason": f"repo_subpath escapes canonical checkout: {sub!r}",
                                }
                            )
    elif selected_mode == "research-workspace":
        if network_profile not in rw.NETWORK_PROFILES:
            research_blockers.append(
                {"code": "INVALID_NETWORK_GRANT", "reason": f"unsupported network_profile: {network_profile!r}"}
            )
        else:
            try:
                rw._normalize_domains(list(allow_domains or []), network_profile)
            except rw.WorkspaceError as exc:
                research_blockers.append({"code": exc.code, "reason": exc.reason})
        if target_repo is not None:
            if not target_repo.is_dir():
                research_blockers.append(
                    {"code": "INVALID_PATH", "reason": f"repository path not found: {target_repo}"}
                )
            else:
                repo_scope["inspection_mode"] = "pinned_git_export"
                sub_rw = repo_scope["subpath"]
                if sub_rw and (
                    any(ch in sub_rw for ch in ("\x00", "\r", "\n"))
                    or any(p in {"", ".", "..", ".git"} for p in sub_rw.split("/"))
                ):
                    research_blockers.append(
                        {"code": "INVALID_PATH", "reason": f"invalid repo_subpath for git-export: {repo_subpath!r}"}
                    )
                try:
                    repo_scope["commit_oid"] = _resolve_git_head_oid(target_repo, repo_ref)
                    repo_scope["repo_path"] = str(target_repo.resolve(strict=True))
                except GovernanceError as exc:
                    research_blockers.append({"code": exc.code, "reason": exc.reason})
        if workspace_id is not None:
            ws_dir, mpath, _ap, _lp = rw._workspace_paths(config.storage.state_root, workspace_id)
            if mpath.exists():
                try:
                    rec, _k, _mp, _ap2, _lp2 = rw.load_and_verify_workspace(
                        config.storage, workspace_id, verify_readonly_snapshot=True
                    )
                    if rec["state"] == "ARCHIVED":
                        research_blockers.append(
                            {"code": "WORKSPACE_ARCHIVED", "reason": f"workspace {workspace_id!r} is ARCHIVED"}
                        )
                    rw._require_no_conflicting_active_session(rec)
                except rw.WorkspaceError as exc:
                    research_blockers.append({"code": exc.code, "reason": exc.reason})

    # 4. Resource admission (explicitly decouples off-repo research/readonly from writer slots!).
    requires_writer_slot = selected_mode == "managed-worktree"
    observed_writer_slots: int | None = None
    if target_repo is not None and target_repo.is_dir():
        wc_status = _run_wc_status(target_repo, config)
        if isinstance(wc_status, dict) and isinstance(wc_status.get("repository"), dict):
            ws_rem = wc_status["repository"].get("writer_slots_remaining")
            if isinstance(ws_rem, int):
                observed_writer_slots = ws_rem
    host_exec_ok = True
    try:
        rc_he, _he_payload = rw._run_wc_host_execution(
            ["--action", "inspect"], config.storage, allow_error=True
        )
        host_exec_ok = rc_he == 0
    except rw.WorkspaceError:
        host_exec_ok = False
    if selected_mode == "research-workspace" and not host_exec_ok:
        warnings.append("worktree-controller host-execution inspection returned non-zero")

    resource_admission = {
        "requires_writer_slot": requires_writer_slot,
        "observed_writer_slots_remaining": observed_writer_slots,
        "host_execution_ready": host_exec_ok,
        "memory_bytes": int(memory_bytes),
        "admitted": True,
    }

    # 5. Output directory & recovery state readiness.
    recovery_ok = True
    if config.governance_root.exists() or config.governance_root.is_symlink():
        try:
            rw._ensure_private_dir(config.governance_root, create=False)
            key_path = config.governance_root / ".authority.key"
            if key_path.exists() or key_path.is_symlink():
                rw.read_authority_key(config.governance_root)
        except rw.WorkspaceError as exc:
            recovery_ok = False
            research_blockers.append({"code": exc.code, "reason": exc.reason})

    outbox_available = True
    if config.outbox_root.exists() or config.outbox_root.is_symlink():
        try:
            ost = config.outbox_root.lstat()
            if stat.S_ISLNK(ost.st_mode) or not stat.S_ISDIR(ost.st_mode) or ost.st_uid != os.getuid():
                outbox_available = False
                research_blockers.append(
                    {"code": "OUTBOX_UNSAFE", "reason": f"outbox root invalid: {config.outbox_root}"}
                )
        except OSError as exc:
            outbox_available = False
            research_blockers.append({"code": "OUTBOX_UNAVAILABLE", "reason": str(exc)})

    # 6. Artifact delivery readiness (explicitly separated from research execution readiness!).
    delivery_readiness = "NOT_REQUIRED"
    delivery_info: dict[str, Any] = {
        "required": bool(delivery_required),
        "readiness": "NOT_REQUIRED",
        "drive_grant_id": drive_grant_id,
        "remote": None,
        "allowed_prefix": None,
        "target_folder_id": None,
        "destination": destination,
        "degraded_reason": None,
        "pending_obligation": False,
        "reused_existing_grant": False,
    }
    if delivery_required:
        if client_eval.get("artifact_delivery_bridge") == "forbidden":
            delivery_blockers.append(
                {
                    "code": "CLIENT_FORBIDDEN",
                    "reason": f"client {client_id!r} is forbidden from controlled Drive delivery",
                }
            )
            delivery_readiness = "BLOCKED"
        elif selected_mode is None:
            delivery_blockers.append(
                {"code": "ADMISSION_MODE_AMBIGUOUS", "reason": "cannot validate delivery without a valid task mode"}
            )
            delivery_readiness = "BLOCKED"
        else:
            try:
                grant_dict, resolved_gid, norm_dest, live_warn = _resolve_drive_authorization(
                    config,
                    mode=selected_mode,
                    drive_grant_id=drive_grant_id,
                    drive_grant_prefix=drive_grant_prefix,
                    drive_folder_id=drive_folder_id,
                    destination=destination,
                    verify_live=check_live_drive,
                )
            except GovernanceError as exc:
                delivery_blockers.append({"code": exc.code, "reason": exc.reason})
                delivery_readiness = "BLOCKED"
            else:
                delivery_info.update(
                    {
                        "drive_grant_id": resolved_gid,
                        "remote": grant_dict["remote"],
                        "allowed_prefix": grant_dict["allowed_prefix"],
                        "target_folder_id": grant_dict["target_folder_id"],
                        "max_file_bytes": grant_dict.get("max_file_bytes"),
                        "max_total_bytes": grant_dict.get("max_total_bytes"),
                        "destination": norm_dest,
                        "reused_existing_grant": resolved_gid is not None,
                    }
                )
                if live_warn is not None:
                    delivery_readiness = "DEGRADED_DEFERRED"
                    delivery_info["degraded_reason"] = live_warn
                    delivery_info["pending_obligation"] = True
                    warnings.append(live_warn)
                else:
                    delivery_readiness = "READY"
        delivery_info["readiness"] = delivery_readiness

    research_readiness = "BLOCKED" if research_blockers else "READY"
    coord_readiness = evaluate_coordination_readiness(
        config,
        client_id=client_id,
        selected_mode=selected_mode,
        dev_admission_ready=(research_readiness == "READY"),
        wc_describe=wc_desc_observed,
        worktree_path=Path(repo_scope["worktree_path"]) if repo_scope.get("worktree_path") else target_wt,
        client_eval=client_eval,
    )
    coordination_blockers = list(coord_readiness.get("blockers") or [])
    overall_ok = (
        research_readiness == "READY"
        and delivery_readiness != "BLOCKED"
        and (
            not require_coordination_ready
            or coord_readiness.get("nexus_write_readiness") == "READY_FOR_LIVE_PROBE"
        )
    )
    return {
        "ok": overall_ok,
        "command": "readiness",
        "selected_mode": selected_mode,
        "development_admission_readiness": research_readiness,
        "research_execution_readiness": research_readiness,
        "artifact_delivery_readiness": delivery_readiness,
        "coordination_readiness": coord_readiness,
        "degraded_delivery": delivery_readiness == "DEGRADED_DEFERRED",
        "client_compatibility": client_eval,
        "isolation": isolation_checks,
        "repository_scope": repo_scope,
        "output_directory_available": outbox_available,
        "recovery_ready": recovery_ok,
        "resource_admission": resource_admission,
        "artifact_delivery": delivery_info,
        "needs_report_output": bool(needs_report_output or delivery_required),
        "research_blockers": research_blockers,
        "delivery_blockers": delivery_blockers,
        "coordination_blockers": coordination_blockers,
        "warnings": warnings,
    }


def _create_task_outbox(outbox_root: Path, task_id: str) -> tuple[Path, int, int]:
    _ensure_gov_private_dir(outbox_root, create=True)
    outbox = outbox_root / task_id
    if outbox.is_symlink():
        raise GovernanceError("OUTBOX_UNSAFE", f"outbox path is a symlink: {outbox}")
    _ensure_gov_private_dir(outbox, create=True)
    fd, ost = _open_dir_no_symlinks(outbox, invalid_code="OUTBOX_UNSAFE")
    os.close(fd)
    if ost.st_uid != os.getuid():
        raise GovernanceError("OUTBOX_UNSAFE", f"outbox owner UID invalid: {outbox}")
    if rw._has_git_checkout_marker(outbox):
        raise GovernanceError("GOVERNED_PATH_FORBIDDEN", f"outbox cannot live inside a Git checkout: {outbox}")
    return outbox, ost.st_dev, ost.st_ino


def admit_task(
    config: GovernanceConfig,
    *,
    task_id: str | None = None,
    client_id: str = "agy",
    session_id: str | None = None,
    mode: str | None = None,
    needs_repo_write: bool | None = None,
    needs_compute: bool | None = None,
    needs_public_data: bool | None = None,
    needs_repo_read: bool | None = None,
    needs_report_output: bool = False,
    repo_path: Path | None = None,
    repo_ref: str = "HEAD",
    repo_subpath: str = "",
    repo_alias: str = "repo",
    worktree_path: Path | None = None,
    workspace_id: str | None = None,
    readonly_files: list[str] | None = None,
    readonly_dirs: list[str] | None = None,
    network_profile: str = "offline",
    allow_domains: list[str] | None = None,
    delivery_required: bool = False,
    drive_grant_id: str | None = None,
    drive_grant_prefix: str | None = None,
    drive_folder_id: str | None = None,
    destination: str | None = None,
    require_delivery_ready: bool = False,
    require_coordination_ready: bool = False,
    memory_bytes: int = rw.DEFAULT_MEMORY_BYTES,
    handoff_from_task_id: str | None = None,
    handoff_from_session_id: str | None = None,
    continuation_context: dict[str, Any] | None = None,
    note: str = "",
) -> dict[str, Any]:
    """Perform fail-closed unified admission, provision workspace/outbox, and persist signed Task record."""
    caller = _ensure_trusted_host_caller(config)
    tid = _validate_gov_id(
        task_id or f"task-{secrets.token_hex(6)}",
        field_name="task_id",
        code="INVALID_TASK_ID",
    )
    sid = session_id or f"agtsess-{tid}-{secrets.token_hex(4)}"
    if not rw._VALID_SESSION_ID_RE.fullmatch(sid):
        raise GovernanceError("INVALID_SESSION_ID", f"invalid session_id: {sid!r}")

    readiness = evaluate_readiness(
        config,
        client_id=client_id,
        mode=mode,
        needs_repo_write=needs_repo_write,
        needs_compute=needs_compute,
        needs_public_data=needs_public_data,
        needs_repo_read=needs_repo_read,
        needs_report_output=needs_report_output,
        repo_path=repo_path,
        repo_ref=repo_ref,
        repo_subpath=repo_subpath,
        worktree_path=worktree_path,
        workspace_id=workspace_id,
        network_profile=network_profile,
        allow_domains=allow_domains,
        delivery_required=delivery_required,
        drive_grant_id=drive_grant_id,
        drive_grant_prefix=drive_grant_prefix,
        drive_folder_id=drive_folder_id,
        destination=destination,
        memory_bytes=memory_bytes,
        check_live_drive=True,
        require_coordination_ready=require_coordination_ready,
    )
    if readiness["research_execution_readiness"] != "READY":
        first = readiness["research_blockers"][0]
        raise GovernanceError(
            first["code"],
            first["reason"],
            recovery_state="ADMISSION_BLOCKED",
            extra={"readiness": readiness},
        )
    if require_coordination_ready and readiness["coordination_readiness"].get("nexus_write_readiness") != "READY_FOR_LIVE_PROBE":
        cblockers = readiness.get("coordination_blockers") or [
            {"code": "COORDINATION_NOT_READY", "reason": "Nexus coordination readiness check failed"}
        ]
        first_c = cblockers[0]
        raise GovernanceError(
            first_c["code"],
            first_c["reason"],
            recovery_state="COORDINATION_ADMISSION_BLOCKED",
            extra={"readiness": readiness},
        )
    if readiness["artifact_delivery_readiness"] == "BLOCKED":
        first = readiness["delivery_blockers"][0]
        raise GovernanceError(
            first["code"],
            first["reason"],
            recovery_state="DELIVERY_ADMISSION_BLOCKED",
            extra={"readiness": readiness},
        )
    if require_delivery_ready and readiness["artifact_delivery_readiness"] == "DEGRADED_DEFERRED":
        raise GovernanceError(
            "DELIVERY_NOT_READY",
            str(readiness["artifact_delivery"].get("degraded_reason") or "delivery temporarily unavailable"),
            recovery_state="DELIVERY_DEGRADED_DEFERRED",
            extra={"readiness": readiness},
        )

    selected_mode = str(readiness["selected_mode"])
    repo_scope = dict(readiness["repository_scope"])
    delivery_info = dict(readiness["artifact_delivery"])
    key = _ensure_gov_key(config.governance_root)
    tpath = _task_path(config.governance_root, tid)

    with rw._file_lock(_task_lock_path(config.governance_root)):
        if tpath.exists() or tpath.is_symlink():
            raise GovernanceError("TASK_ALREADY_EXISTS", f"task {tid!r} is already admitted")

    rw_scope: dict[str, Any] | None = None
    outbox_dir: Path | None = None
    outbox_dev: int | None = None
    outbox_ino: int | None = None
    allowed_write_roots: list[str] = []
    eff_net_profile = "host-restricted"
    eff_allowed_domains: list[str] = []

    if selected_mode == "research-workspace":
        if workspace_id is not None:
            eff_wid = workspace_id
        else:
            base_wid = f"rws-{re.sub(r'[^a-z0-9_-]', '-', tid.lower())[:40]}"
            eff_wid = base_wid
            while True:
                cand_dir, cand_manifest, _ap, _lp = rw._workspace_paths(config.storage.state_root, eff_wid)
                if not cand_manifest.exists() and not cand_dir.exists() and not cand_dir.is_symlink():
                    break
                eff_wid = f"{base_wid[:36]}-{secrets.token_hex(3)}"
        _ws_dir, ws_manifest, _ap, _lp = rw._workspace_paths(config.storage.state_root, eff_wid)
        if workspace_id is not None and ws_manifest.exists():
            try:
                ws_rec, _wk, _mp, _ap2, _lp2 = rw.load_and_verify_workspace(
                    config.storage, eff_wid, verify_readonly_snapshot=True
                )
                if ws_rec["state"] == "ARCHIVED":
                    raise GovernanceError("WORKSPACE_ARCHIVED", f"workspace {eff_wid!r} is ARCHIVED")
                rw._require_no_conflicting_active_session(ws_rec)
            except rw.WorkspaceError as exc:
                raise GovernanceError(exc.code, exc.reason) from exc
            if ws_rec.get("client_id") != client_id:
                raise GovernanceError(
                    "WORKSPACE_CLIENT_MISMATCH",
                    f"workspace {eff_wid!r} belongs to client {ws_rec.get('client_id')!r}, not {client_id!r}",
                )
            if readonly_files or readonly_dirs:
                raise GovernanceError(
                    "WORKSPACE_GRANT_IMMUTABLE",
                    f"cannot add readonly_files/readonly_dirs when attaching to existing workspace {eff_wid!r}",
                )
            ws_grant = ws_rec.get("grant") or {}
            ws_net = str(ws_grant.get("network_profile") or "offline")
            ws_domains = list(ws_grant.get("allowed_domains") or [])
            try:
                req_domains = rw._normalize_domains(list(allow_domains or []), network_profile)
            except rw.WorkspaceError as exc:
                raise GovernanceError(exc.code, exc.reason) from exc
            if (network_profile != "offline" and network_profile != ws_net) or (
                req_domains and req_domains != ws_domains
            ):
                raise GovernanceError(
                    "WORKSPACE_GRANT_MISMATCH",
                    f"requested network grant ({network_profile!r}, {req_domains!r}) conflicts with "
                    f"existing workspace {eff_wid!r} grant ({ws_net!r}, {ws_domains!r})",
                )
            if repo_scope.get("repo_path"):
                ws_ro_inputs = ws_grant.get("readonly_inputs") or []
                req_repo = str(repo_scope["repo_path"])
                req_oid = str(repo_scope.get("commit_oid") or "")
                req_sub = str(repo_scope.get("subpath") or "")
                matched_export = any(
                    isinstance(inp, dict)
                    and inp.get("kind") == "git-export"
                    and str(inp.get("repo") or "") == req_repo
                    and str(inp.get("commit_oid") or "") == req_oid
                    and str(inp.get("subpath") or "") == req_sub
                    for inp in ws_ro_inputs
                )
                if not matched_export:
                    raise GovernanceError(
                        "WORKSPACE_GRANT_MISMATCH",
                        f"existing workspace {eff_wid!r} lacks matching pinned git-export for "
                        f"repo={req_repo!r} commit={req_oid!r} subpath={req_sub!r}",
                    )
            eff_net_profile = ws_net
            eff_allowed_domains = ws_domains
        else:
            git_exports: list[str] = []
            if repo_scope.get("repo_path") and repo_scope.get("commit_oid"):
                spec = f"{repo_alias}={repo_scope['repo_path']}@{repo_scope['commit_oid']}"
                if repo_scope.get("subpath"):
                    spec += f":{repo_scope['subpath']}"
                git_exports.append(spec)
            ws_drive_prefix: str | None = None
            ws_drive_fid: str | None = None
            ws_drive_auth_ref: dict[str, Any] | None = None
            ws_drive_max_file = int(delivery_info.get("max_file_bytes") or rw.DEFAULT_MAX_FILE_BYTES)
            ws_drive_max_total = int(delivery_info.get("max_total_bytes") or rw.DEFAULT_MAX_TOTAL_BYTES)
            if (
                delivery_required
                and readiness["artifact_delivery_readiness"] == "READY"
                and delivery_info.get("remote")
                and delivery_info.get("allowed_prefix")
            ):
                ws_drive_prefix = f"{delivery_info['remote']}{delivery_info['allowed_prefix']}"
                ws_drive_fid = delivery_info.get("target_folder_id")
                if delivery_info.get("drive_grant_id"):
                    ws_drive_auth_ref = {
                        "kind": "drive-grant/v1",
                        "grant_id": str(delivery_info["drive_grant_id"]),
                        "governance_root": str(config.governance_root),
                    }
            try:
                reg = rw.register_workspace(
                    config=config.storage,
                    workspace_id=eff_wid,
                    client_id=client_id,
                    readonly_files=list(readonly_files or []),
                    readonly_git_exports=git_exports,
                    readonly_dirs=list(readonly_dirs or []),
                    network_profile=network_profile,
                    allow_domains=list(allow_domains or []),
                    drive_grant_prefix=ws_drive_prefix,
                    drive_folder_id=ws_drive_fid,
                    drive_max_file_bytes=ws_drive_max_file,
                    drive_max_total_bytes=ws_drive_max_total,
                    drive_authority_ref=ws_drive_auth_ref,
                    memory_bytes=memory_bytes,
                )
            except rw.WorkspaceError as exc:
                raise GovernanceError(exc.code, exc.reason) from exc
            ws_rec = reg["workspace"]
            eff_net_profile = str(ws_rec["grant"]["network_profile"])
            eff_allowed_domains = list(ws_rec["grant"].get("allowed_domains") or [])
        rw_scope = {
            "workspace_id": ws_rec["workspace_id"],
            "work_dir": ws_rec["work_dir"],
            "readonly_dir": ws_rec["readonly_dir"],
            "grant_sha256": ws_rec["grant_sha256"],
        }
        allowed_write_roots = [str(ws_rec["work_dir"])]
    elif selected_mode == "canonical-readonly":
        if needs_report_output or delivery_required:
            outbox_dir, outbox_dev, outbox_ino = _create_task_outbox(config.outbox_root, tid)
            allowed_write_roots = [str(outbox_dir)]
    elif selected_mode == "managed-worktree":
        wt_str = str(repo_scope["worktree_path"])
        allowed_write_roots = [wt_str]
        if needs_report_output or delivery_required:
            outbox_dir, outbox_dev, outbox_ino = _create_task_outbox(config.outbox_root, tid)
            allowed_write_roots.append(str(outbox_dir))

    now = rw._now_iso()
    persisted_continuation: dict[str, Any] | None = None
    if continuation_context is not None:
        brief_path = _tasks_dir(config.governance_root) / f"{tid}.continuation.json"
        if selected_mode == "managed-worktree":
            wt_disp = str(repo_scope.get("worktree_path") or "")
            lawful_path = (
                f"agent-session launch --task-id {tid} "
                f"(topology: agent-session -> worktree-session --path {wt_disp} -> {client_id})"
            )
        else:
            lawful_path = f"agent-session launch --task-id {tid} (mode: {selected_mode}, client: {client_id})"
        cont_payload = dict(continuation_context)
        cont_payload.setdefault("lawful_continuation_path", lawful_path)
        brief_doc = {
            "schema_version": GOVERNANCE_SCHEMA_VERSION,
            "contract": "task-continuation-brief/v1",
            "task_id": tid,
            "session_id": sid,
            "task_mode": selected_mode,
            "client_id": client_id,
            "created_at": now,
            "lawful_continuation_path": cont_payload["lawful_continuation_path"],
            "repository_scope": repo_scope,
            "continuation": cont_payload,
        }
        brief_bytes = rw.canonical_json_bytes(brief_doc)
        brief_sha = hashlib.sha256(brief_bytes).hexdigest()
        _ensure_gov_private_dir(brief_path.parent, create=True)
        rw._atomic_write_json(brief_path, brief_doc)
        persisted_continuation = {
            **cont_payload,
            "brief_path": str(brief_path),
            "brief_sha256": brief_sha,
        }

    record: dict[str, Any] = {
        "schema_version": GOVERNANCE_SCHEMA_VERSION,
        "contract": TASK_ADMISSION_CONTRACT,
        "record_version": 1,
        "task_id": tid,
        "owner_uid": os.getuid(),
        "state": "ADMITTED",
        "created_at": now,
        "updated_at": now,
        "admitted_by": caller,
        "client_id": client_id,
        "client_compatibility": readiness["client_compatibility"],
        "session_id": sid,
        "task_mode": selected_mode,
        "repository_scope": repo_scope,
        "write_scope": {
            "repo_writable": selected_mode == "managed-worktree",
            "allowed_write_roots": allowed_write_roots,
            "outbox_dir": str(outbox_dir) if outbox_dir else None,
            "outbox_dev": outbox_dev,
            "outbox_ino": outbox_ino,
        },
        "research_workspace_scope": rw_scope,
        "network_profile": eff_net_profile,
        "allowed_domains": eff_allowed_domains,
        "artifact_delivery": {
            **delivery_info,
            "pending_obligation": bool(delivery_required),
            "delivery_ids": [],
            "completed_delivery_id": None,
        },
        "correlation_refs": _build_correlation_refs(
            source_mode=selected_mode,
            allocation_id=(repo_scope or {}).get("allocation_id"),
            task_key=(repo_scope or {}).get("task_key"),
            authority_key=(repo_scope or {}).get("authority_key"),
            worktree_path=(repo_scope or {}).get("worktree_path"),
            drive_grant_id=delivery_info.get("drive_grant_id"),
            drive_grant_sha256=delivery_info.get("drive_grant_sha256"),
            target_folder_id=delivery_info.get("target_folder_id"),
        ),
        "resource_admission": readiness["resource_admission"],
        "readiness_snapshot": {
            "development_admission_readiness": readiness["development_admission_readiness"],
            "research_execution_readiness": readiness["research_execution_readiness"],
            "artifact_delivery_readiness": readiness["artifact_delivery_readiness"],
            "coordination_readiness": readiness["coordination_readiness"],
            "degraded_delivery": readiness["degraded_delivery"],
            "warnings": readiness["warnings"],
        },
        "recovery": {
            "mode_upgrade_forbidden": True,
            "handoff_from_task_id": handoff_from_task_id,
            "handoff_from_session_id": handoff_from_session_id,
            "continuation_context": persisted_continuation,
            "recovery_commands": [
                f"agent-session task inspect --task-id {tid}",
                f"agent-session deliver submit --task-id {tid} --source <relpath>",
            ],
        },
        "note": note,
    }
    record["task_mac"] = _compute_record_mac(key, record, "task_mac")

    with rw._file_lock(_task_lock_path(config.governance_root)):
        if tpath.exists() or tpath.is_symlink():
            raise GovernanceError("TASK_ALREADY_EXISTS", f"task {tid!r} is already admitted")
        rw._atomic_write_json(tpath, record)
        _append_gov_audit(
            _task_audit_path(config.governance_root),
            key,
            {
                "at": now,
                "event": "task_admit",
                "task_id": tid,
                "client_id": client_id,
                "session_id": sid,
                "task_mode": selected_mode,
                "research_execution_readiness": readiness["research_execution_readiness"],
                "artifact_delivery_readiness": readiness["artifact_delivery_readiness"],
                "workspace_id": rw_scope["workspace_id"] if rw_scope else None,
            },
        )
    return {"ok": True, "command": "admit", "task": record, "readiness": readiness}


def load_and_verify_task(config: GovernanceConfig, task_id: str) -> dict[str, Any]:
    tid = _validate_gov_id(task_id, field_name="task_id", code="INVALID_TASK_ID")
    key = _read_gov_key(config.governance_root)
    try:
        record = rw._read_json_safe(
            _task_path(config.governance_root, tid),
            missing_code="TASK_NOT_FOUND",
            unsafe_code="TASK_AUTH_INVALID",
            corrupt_code="TASK_AUTH_INVALID",
        )
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc

    if (
        record.get("contract") != TASK_ADMISSION_CONTRACT
        or record.get("schema_version") != GOVERNANCE_SCHEMA_VERSION
        or record.get("task_id") != tid
        or record.get("owner_uid") != os.getuid()
    ):
        raise GovernanceError("TASK_AUTH_INVALID", f"task record metadata/UID invalid: {tid!r}")
    stored_mac = record.get("task_mac")
    expected_mac = _compute_record_mac(key, record, "task_mac")
    if not isinstance(stored_mac, str) or not hmac.compare_digest(stored_mac, expected_mac):
        raise GovernanceError("TASK_AUTH_INVALID", f"task record HMAC verification failed: {tid!r}")
    return record


def _update_task_record(
    config: GovernanceConfig,
    task_id: str,
    mutator: Callable[[dict[str, Any]], None],
    *,
    audit_event: str,
    audit_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    key = _read_gov_key(config.governance_root)
    now = rw._now_iso()
    with rw._file_lock(_task_lock_path(config.governance_root)):
        record = load_and_verify_task(config, task_id)
        mutator(record)
        record["record_version"] = int(record.get("record_version", 1)) + 1
        record["updated_at"] = now
        record["task_mac"] = _compute_record_mac(key, record, "task_mac")
        rw._atomic_write_json(_task_path(config.governance_root, task_id), record)
        _append_gov_audit(
            _task_audit_path(config.governance_root),
            key,
            {"at": now, "event": audit_event, "task_id": task_id, **(audit_extra or {})},
        )
    return record


def list_tasks(config: GovernanceConfig) -> dict[str, Any]:
    tdir = _tasks_dir(config.governance_root)
    if not tdir.exists():
        return {"ok": True, "command": "task.list", "tasks": []}
    tasks: list[dict[str, Any]] = []
    for entry in sorted(tdir.iterdir()):
        if not entry.name.endswith(".json") or entry.name.startswith("."):
            continue
        tid = entry.name.removesuffix(".json")
        tasks.append(load_and_verify_task(config, tid))
    return {"ok": True, "command": "task.list", "tasks": tasks}


def inspect_task(config: GovernanceConfig, task_id: str) -> dict[str, Any]:
    record = load_and_verify_task(config, task_id)
    key = _read_gov_key(config.governance_root)
    events = _verify_gov_audit(_task_audit_path(config.governance_root), key)
    task_events = [e for e in events if e.get("task_id") == task_id]
    return {
        "ok": True,
        "command": "task.inspect",
        "task_mac_verified": True,
        "audit_chain_verified": True,
        "task": record,
        "audit_events": task_events,
    }


def _sanitize_checkpoint_paths(paths: list[str] | None) -> list[str]:
    cleaned: list[str] = []
    for raw in paths or []:
        text = str(raw).strip()
        if not text:
            continue
        if any(ch in text for ch in ("\x00", "\r", "\n")):
            raise GovernanceError("INVALID_CHECKPOINT_PATH", f"invalid control character in checkpoint path: {raw!r}")
        p = Path(os.path.expanduser(text))
        if not p.is_absolute():
            raise GovernanceError("INVALID_CHECKPOINT_PATH", f"checkpoint path must be absolute: {raw!r}")
        if is_protected_or_sensitive_path(p):
            raise GovernanceError(
                "CHECKPOINT_PATH_FORBIDDEN",
                f"checkpoint path references protected/sensitive host or Holdout location: {raw!r}",
            )
        cleaned.append(str(p.resolve(strict=False)))
    return cleaned


def handoff_task(
    config: GovernanceConfig,
    *,
    from_task_id: str | None = None,
    from_session_id: str | None = None,
    new_task_id: str | None = None,
    to_mode: str,
    client_id: str = "agy",
    repo_path: Path | None = None,
    repo_ref: str = "HEAD",
    repo_subpath: str = "",
    worktree_path: Path | None = None,
    workspace_id: str | None = None,
    readonly_files: list[str] | None = None,
    readonly_dirs: list[str] | None = None,
    network_profile: str = "offline",
    allow_domains: list[str] | None = None,
    delivery_required: bool = False,
    drive_grant_id: str | None = None,
    drive_grant_prefix: str | None = None,
    drive_folder_id: str | None = None,
    destination: str | None = None,
    origin_conversation_id: str | None = None,
    checkpoint_paths: list[str] | None = None,
    governance_matter_id: str | None = None,
    summary: str = "",
    controller_allocation_id: str | None = None,
    controller_lifecycle: str | None = None,
    lease_recovery_status: str | None = None,
    reference_handoff: dict[str, Any] | None = None,
    continued_from_delivery_ids: list[str] | None = None,
    continued_from_provider_ancestor: dict[str, Any] | None = None,
    require_coordination_ready: bool = False,
    note: str = "",
) -> dict[str, Any]:
    """Perform formal mode transition via lifecycle handoff (never mutating a live session)."""
    _ensure_trusted_host_caller(config)
    origin_task: dict[str, Any] | None = None
    eff_from_sid = from_session_id
    eff_repo = repo_path
    eff_grant_id = drive_grant_id
    eff_prefix = drive_grant_prefix
    eff_fid = drive_folder_id
    eff_dest = destination
    eff_origin_conv = origin_conversation_id
    eff_matter = governance_matter_id
    inherited_checkpoints: list[str] = []

    if from_task_id is not None:
        origin_task = load_and_verify_task(config, from_task_id)
        if origin_task.get("state") == "HANDED_OFF":
            raise GovernanceError(
                "TASK_ALREADY_HANDED_OFF",
                f"task {from_task_id!r} was already handed off to {origin_task.get('handed_off_to_task_id')!r}",
            )
        eff_from_sid = eff_from_sid or str(origin_task.get("session_id") or "")
        if eff_repo is None and origin_task.get("repository_scope", {}).get("repo_path"):
            eff_repo = Path(origin_task["repository_scope"]["repo_path"])
        orig_ad = origin_task.get("artifact_delivery") or {}
        if eff_grant_id is None and orig_ad.get("drive_grant_id"):
            eff_grant_id = orig_ad["drive_grant_id"]
        elif (
            eff_grant_id is None
            and eff_prefix is None
            and orig_ad.get("remote")
            and orig_ad.get("allowed_prefix")
            and orig_ad.get("target_folder_id")
        ):
            eff_prefix = f"{orig_ad['remote']}{orig_ad['allowed_prefix']}"
            eff_fid = eff_fid or str(orig_ad["target_folder_id"])
        if eff_dest is None and orig_ad.get("destination"):
            eff_dest = orig_ad["destination"]
        if not delivery_required and orig_ad.get("required"):
            delivery_required = True
        prev_cont = (origin_task.get("recovery") or {}).get("continuation_context")
        if isinstance(prev_cont, dict):
            eff_origin_conv = eff_origin_conv or prev_cont.get("origin_conversation_id")
            eff_matter = eff_matter or prev_cont.get("governance_matter_id")
            inherited_checkpoints = list(prev_cont.get("checkpoint_paths") or [])
    elif not from_session_id:
        raise GovernanceError(
            "INVALID_HANDOFF",
            "handoff requires --from-task-id or --from-session-id",
        )

    merged_checkpoints = list(
        dict.fromkeys([*inherited_checkpoints, *_sanitize_checkpoint_paths(checkpoint_paths)])
    )
    norm_cont_dids: list[str] = []
    if continued_from_delivery_ids:
        for raw_did in continued_from_delivery_ids:
            vdid = _validate_gov_id(str(raw_did), field_name="continued_from_delivery_id", code="INVALID_CONTINUATION")
            if vdid not in norm_cont_dids:
                norm_cont_dids.append(vdid)
    norm_cont_prov: dict[str, Any] | None = None
    if continued_from_provider_ancestor is not None:
        if not isinstance(continued_from_provider_ancestor, dict):
            raise GovernanceError("INVALID_CONTINUATION", "continued_from_provider_ancestor must be an object")
        p_name = str(continued_from_provider_ancestor.get("provider") or "").strip().lower()
        p_pid = continued_from_provider_ancestor.get("pid")
        p_boot = continued_from_provider_ancestor.get("boot_id")
        p_ticks = continued_from_provider_ancestor.get("start_ticks")
        p_exe = str(continued_from_provider_ancestor.get("exe_realpath") or "")
        if (
            p_name not in rw.ALLOWED_CLIENTS
            or type(p_pid) is not int
            or p_pid < 1
            or not isinstance(p_boot, str)
            or not p_boot
            or type(p_ticks) is not int
            or not p_exe
        ):
            raise GovernanceError(
                "INVALID_CONTINUATION",
                "continued_from_provider_ancestor must contain verified (provider, pid, boot_id, start_ticks, exe_realpath)",
            )
        norm_cont_prov = {
            "provider": p_name,
            "pid": p_pid,
            "boot_id": p_boot,
            "start_ticks": p_ticks,
            "exe_realpath": p_exe,
        }

    continuation_context: dict[str, Any] | None = None
    if any(
        [
            eff_origin_conv,
            merged_checkpoints,
            eff_matter,
            summary.strip(),
            controller_allocation_id,
            controller_lifecycle,
            lease_recovery_status,
            reference_handoff,
            norm_cont_dids,
            norm_cont_prov,
        ]
    ):
        continuation_context = {
            "from_task_id": from_task_id,
            "from_session_id": eff_from_sid,
            "origin_conversation_id": eff_origin_conv,
            "checkpoint_paths": merged_checkpoints,
            "governance_matter_id": eff_matter,
            "summary": summary.strip()[:2000],
            "controller_allocation_id": controller_allocation_id,
            "controller_lifecycle": controller_lifecycle,
            "lease_recovery_status": lease_recovery_status,
            "reference_handoff": dict(reference_handoff) if isinstance(reference_handoff, dict) else None,
            **({"continued_from_delivery_ids": norm_cont_dids} if norm_cont_dids else {}),
            **({"continued_from_provider_ancestor": norm_cont_prov} if norm_cont_prov is not None else {}),
        }

    admitted = admit_task(
        config,
        task_id=new_task_id,
        client_id=client_id,
        mode=to_mode,
        repo_path=eff_repo,
        repo_ref=repo_ref,
        repo_subpath=repo_subpath,
        worktree_path=worktree_path,
        workspace_id=workspace_id,
        readonly_files=readonly_files,
        readonly_dirs=readonly_dirs,
        network_profile=network_profile,
        allow_domains=allow_domains,
        delivery_required=delivery_required,
        drive_grant_id=eff_grant_id,
        drive_grant_prefix=eff_prefix,
        drive_folder_id=eff_fid,
        destination=eff_dest,
        require_coordination_ready=require_coordination_ready,
        handoff_from_task_id=from_task_id,
        handoff_from_session_id=eff_from_sid,
        continuation_context=continuation_context,
        note=note or f"handoff from {from_task_id or eff_from_sid}",
    )
    if origin_task is not None and from_task_id is not None:
        new_tid = admitted["task"]["task_id"]
        _update_task_record(
            config,
            from_task_id,
            lambda rec: rec.update({"state": "HANDED_OFF", "handed_off_to_task_id": new_tid}),
            audit_event="task_handoff",
            audit_extra={"handed_off_to_task_id": new_tid, "to_mode": to_mode},
        )
    return {"ok": True, "command": "task.handoff", **admitted}


def continue_task(
    config: GovernanceConfig,
    *,
    from_task_id: str | None = None,
    from_session_id: str | None = None,
    from_conversation_id: str | None = None,
    new_task_id: str | None = None,
    to_mode: str = "managed-worktree",
    client_id: str = "agy",
    repo_path: Path | None = None,
    repo_ref: str = "HEAD",
    repo_subpath: str = "",
    worktree_path: Path | None = None,
    reference_handoff_worktree: Path | None = None,
    workspace_id: str | None = None,
    checkpoint_paths: list[str] | None = None,
    governance_matter_id: str | None = None,
    summary: str = "",
    resume_retained: bool = False,
    resume_owner: str | None = None,
    continued_from_delivery_ids: list[str] | None = None,
    continued_from_provider_ancestor: dict[str, Any] | None = None,
    require_coordination_ready: bool = False,
    note: str = "",
) -> dict[str, Any]:
    """Host-trusted controlled legacy/old-session continuation reusing Controller lifecycle.

    Guarantees:
      - Never callable inside an active Research Workspace / Canonical Read-only session.
      - Never preempts a live Controller writer lease holder (`WRITER_LEASE_HELD`).
      - Never allocates extra worktrees to dodge conflicts or mutates canonical / HANDOFF_READY checkouts.
      - Optionally invokes formal CAS `worktree-controller resume` ONLY for `RETAINED` checkouts
        with no live holder when `resume_retained=True` and `resume_owner` matches exact record owner.
      - Supports ``reference_handoff_worktree`` to read-only bind a frozen ``HANDOFF_READY``/``PRESERVED``
        worktree (preserving its frozen commit & queued integration intent untouched) onto a separate
        lawful ``ACTIVE`` linked worktree ``--path``.
      - Preserves task checkpoints/context into a signed `0600` continuation brief bound to the new task.
    """
    _ensure_trusted_host_caller(config)
    eff_from_sid = from_session_id or (f"conv:{from_conversation_id}" if from_conversation_id else None)
    if from_task_id is None and not eff_from_sid:
        raise GovernanceError(
            "INVALID_CONTINUATION",
            "continue requires --from-task-id, --from-session-id, or --from-conversation-id",
        )

    ctrl_alloc_id: str | None = None
    ctrl_lifecycle: str | None = None
    lease_recovery_status = "NOT_APPLICABLE"
    ref_handoff_info: dict[str, Any] | None = None

    if reference_handoff_worktree is not None:
        if not reference_handoff_worktree.expanduser().is_dir():
            raise GovernanceError(
                "INVALID_PATH",
                f"--reference-handoff-worktree must be an existing directory: {reference_handoff_worktree}",
            )
        ref_resolved = reference_handoff_worktree.expanduser().resolve(strict=True)
        ref_desc = _run_wc_describe(ref_resolved, config)
        ref_code = str(ref_desc.get("code") or "")
        ref_role = str(ref_desc.get("role") or "")
        ref_same_can = bool(
            ref_desc.get("repository_path")
            and ref_desc.get("worktree_path")
            and str(ref_desc.get("repository_path")) == str(ref_desc.get("worktree_path"))
        )
        if ref_code == "OUTSIDE_CONTROLLER_GOVERNANCE":
            raise GovernanceError(
                "NOT_A_MANAGED_WORKTREE",
                f"reference handoff worktree is outside Controller governance: {ref_resolved}",
            )
        if (
            ref_role in {"canonical", "control-plane"}
            or ref_desc.get("canonical_protected") is True
            or ref_code == "BLOCK_CANONICAL"
            or ref_same_can
        ):
            raise GovernanceError(
                "CANONICAL_WRITE_FORBIDDEN",
                f"reference handoff worktree cannot be a protected canonical checkout: {ref_resolved}",
            )
        if ref_code != "WRITER_SESSION_DESCRIBED":
            raise GovernanceError(
                "WORKTREE_NOT_ELIGIBLE",
                f"worktree-controller did not describe reference handoff worktree (code={ref_code!r})",
            )
        ref_lifecycle = str(ref_desc.get("lifecycle") or "")
        if ref_lifecycle not in {"HANDOFF_READY", "PRESERVED"}:
            raise GovernanceError(
                "INVALID_REFERENCE_HANDOFF_LIFECYCLE",
                (
                    f"--reference-handoff-worktree {ref_resolved} has lifecycle {ref_lifecycle!r}; "
                    "expected frozen HANDOFF_READY or PRESERVED worktree"
                ),
            )
        frozen_commit: str | None = None
        if (ref_resolved / ".git").exists():
            frozen_commit = _resolve_git_head_oid(ref_resolved, "HEAD")
        elif isinstance(ref_desc.get("head_oid"), str) and ref_desc.get("head_oid"):
            frozen_commit = str(ref_desc["head_oid"])
        elif isinstance(ref_desc.get("commit_oid"), str) and ref_desc.get("commit_oid"):
            frozen_commit = str(ref_desc["commit_oid"])

        queued_intent: dict[str, Any] | None = None
        ref_repo_str = str(ref_desc.get("repository_path") or "")
        ref_alloc_id = str(ref_desc.get("allocation_id") or "").strip()
        ref_auth_key = str(ref_desc.get("authority_key") or "").strip()
        if ref_repo_str:
            ref_status = _run_wc_status(Path(ref_repo_str), config)
            if isinstance(ref_status, dict):
                for row in ref_status.get("worktrees") or []:
                    if isinstance(row, dict) and str(row.get("path") or "") == str(ref_resolved):
                        if isinstance(row.get("integration_intent"), dict):
                            queued_intent = _normalize_integration_intent_summary(row["integration_intent"])
                        if frozen_commit is None and isinstance(row.get("head_oid"), str):
                            frozen_commit = str(row["head_oid"])
                        break
            if queued_intent is None:
                iq_rows = _run_wc_integration_queue(Path(ref_repo_str), config)
                matched_rows: list[dict[str, Any]] = []
                for irow in iq_rows:
                    i_alloc = str(irow.get("allocation_id") or "").strip()
                    i_src_alloc = str(irow.get("source_allocation_id") or "").strip()
                    i_src_allocs = {
                        str(x).strip()
                        for x in (irow.get("source_allocations") or [])
                        if isinstance(x, str) and x.strip()
                    }
                    i_auth = str(irow.get("authority_key") or "").strip()
                    i_wt = str(
                        irow.get("worktree_path") or irow.get("source_worktree") or irow.get("path") or ""
                    ).strip()
                    if (
                        (ref_alloc_id and (i_alloc == ref_alloc_id or i_src_alloc == ref_alloc_id or ref_alloc_id in i_src_allocs))
                        or (i_wt and i_wt == str(ref_resolved))
                        or (ref_auth_key and i_auth == ref_auth_key)
                    ):
                        matched_rows.append(irow)
                if matched_rows:
                    non_terminal = [
                        r
                        for r in matched_rows
                        if str(r.get("status") or r.get("state") or "").upper()
                        not in {"CANCELLED", "SUPERSEDED", "ABANDONED"}
                    ]
                    chosen = non_terminal[-1] if non_terminal else matched_rows[-1]
                    queued_intent = _normalize_integration_intent_summary(chosen)
                    if frozen_commit is None and isinstance(chosen.get("head_oid"), str):
                        frozen_commit = str(chosen["head_oid"])
        ref_handoff_info = {
            "worktree_path": str(ref_resolved),
            "allocation_id": str(ref_desc.get("allocation_id") or "") or None,
            "lifecycle": ref_lifecycle,
            "owner": str(ref_desc.get("owner") or "") or None,
            "task_key": str(ref_desc.get("task_key") or "") or None,
            "frozen_commit": frozen_commit,
            "integration_intent": queued_intent,
            "origin_conversation_id": from_conversation_id,
            "governance_matter_id": governance_matter_id,
            "lifecycle_mutated": False,
        }

    if to_mode == "managed-worktree":
        wt_candidate = worktree_path or repo_path
        if wt_candidate is None or not wt_candidate.expanduser().is_dir():
            raise GovernanceError(
                "INVALID_PATH",
                "managed-worktree continuation requires an existing linked worktree --path",
            )
        wt_resolved = wt_candidate.expanduser().resolve(strict=True)
        if ref_handoff_info is not None and str(wt_resolved) == ref_handoff_info["worktree_path"]:
            raise GovernanceError(
                "CHECKOUT_LIFECYCLE_NOT_ACTIVE",
                (
                    f"--path ({wt_resolved}) must be a separate ACTIVE linked worktree, "
                    "not the frozen --reference-handoff-worktree"
                ),
                recovery_state="LIFECYCLE_FROZEN",
            )
        desc = _run_wc_describe(wt_resolved, config)
        dcode = str(desc.get("code") or "")
        role = str(desc.get("role") or "")
        same_can = bool(
            desc.get("repository_path")
            and desc.get("worktree_path")
            and str(desc.get("repository_path")) == str(desc.get("worktree_path"))
        )
        if dcode == "OUTSIDE_CONTROLLER_GOVERNANCE":
            raise GovernanceError(
                "NOT_A_MANAGED_WORKTREE",
                f"path is outside Controller governance: {wt_resolved}",
            )
        if (
            role in {"canonical", "control-plane"}
            or desc.get("canonical_protected") is True
            or dcode == "BLOCK_CANONICAL"
            or same_can
        ):
            raise GovernanceError(
                "CANONICAL_WRITE_FORBIDDEN",
                f"refusing managed-worktree continuation on protected canonical checkout: {wt_resolved}",
            )
        if dcode != "WRITER_SESSION_DESCRIBED":
            raise GovernanceError(
                "WORKTREE_NOT_ELIGIBLE",
                f"worktree-controller did not confirm linked worktree eligibility (code={dcode!r})",
            )

        ctrl_alloc_id = str(desc.get("allocation_id") or "") or None
        ctrl_lifecycle = str(desc.get("lifecycle") or "") or None
        ctrl_owner = str(desc.get("owner") or "")
        ctrl_repo = Path(str(desc.get("repository_path") or wt_resolved))

        lease = desc.get("lease")
        if isinstance(lease, dict):
            holder = lease.get("holder")
            if isinstance(holder, dict) and rw.is_process_identity_alive(
                {
                    "pid": holder.get("pid"),
                    "boot_id": holder.get("boot_id"),
                    "start_ticks": holder.get("start_ticks"),
                }
            ):
                raise GovernanceError(
                    "WRITER_LEASE_HELD",
                    (
                        f"cannot continue on {wt_resolved}: live holder pid={holder.get('pid')} "
                        f"(client={holder.get('client_id')!r}, lease={lease.get('lease_id')!r}) is still active; "
                        "never preempt a live lease"
                    ),
                    recovery_state="LIVE_HOLDER_ACTIVE",
                )
            lease_recovery_status = "STALE_LEASE_DETECTED_NO_LIVE_HOLDER"
        else:
            lease_recovery_status = "NO_ACTIVE_LEASE"

        if ctrl_lifecycle == "RETAINED":
            if not resume_retained:
                raise GovernanceError(
                    "CHECKOUT_LIFECYCLE_NOT_ACTIVE",
                    (
                        f"linked worktree {wt_resolved} is RETAINED; pass --resume-retained --owner {ctrl_owner!r} "
                        "to lawfully resume via Controller CAS before continuing"
                    ),
                    recovery_state="RETAINED_REQUIRES_RESUME",
                )
            if not resume_owner or resume_owner != ctrl_owner:
                raise GovernanceError(
                    "OWNER_MISMATCH",
                    f"refusing resume: --owner {resume_owner!r} does not match Controller allocation owner {ctrl_owner!r}",
                )
            wc_status = _run_wc_status(ctrl_repo, config)
            rec_ver: int | None = None
            if isinstance(wc_status, dict):
                for row in wc_status.get("worktrees") or []:
                    if isinstance(row, dict) and str(row.get("path") or "") == str(wt_resolved):
                        rv_raw = row.get("record_version")
                        if isinstance(rv_raw, int) and not isinstance(rv_raw, bool):
                            rec_ver = rv_raw
                        break
            if rec_ver is None:
                raise GovernanceError(
                    "WC_RECORD_VERSION_UNAVAILABLE",
                    f"unable to determine exact Controller record_version for CAS resume of {wt_resolved}",
                )
            _run_wc_resume(ctrl_repo, wt_resolved, rec_ver, resume_owner, config)
            desc_after = _run_wc_describe(wt_resolved, config)
            ctrl_lifecycle = str(desc_after.get("lifecycle") or "") or None
            if ctrl_lifecycle != "ACTIVE":
                raise GovernanceError(
                    "WC_RESUME_FAILED",
                    f"Controller resume did not transition {wt_resolved} to ACTIVE (got {ctrl_lifecycle!r})",
                )
            lease_recovery_status = f"RESUMED_FROM_RETAINED_CAS_V{rec_ver}"
        elif ctrl_lifecycle != "ACTIVE":
            raise GovernanceError(
                "CHECKOUT_LIFECYCLE_NOT_ACTIVE",
                (
                    f"linked worktree {wt_resolved} lifecycle is {ctrl_lifecycle!r} (must be ACTIVE); "
                    "HANDOFF_READY / PRESERVED allocations cannot be silently mutated"
                ),
                recovery_state="LIFECYCLE_FROZEN",
            )

    handoff_res = handoff_task(
        config,
        from_task_id=from_task_id,
        from_session_id=eff_from_sid,
        new_task_id=new_task_id,
        to_mode=to_mode,
        client_id=client_id,
        repo_path=repo_path,
        repo_ref=repo_ref,
        repo_subpath=repo_subpath,
        worktree_path=worktree_path,
        workspace_id=workspace_id,
        origin_conversation_id=from_conversation_id,
        checkpoint_paths=checkpoint_paths,
        governance_matter_id=governance_matter_id,
        summary=summary,
        controller_allocation_id=ctrl_alloc_id,
        controller_lifecycle=ctrl_lifecycle,
        lease_recovery_status=lease_recovery_status,
        reference_handoff=ref_handoff_info,
        continued_from_delivery_ids=continued_from_delivery_ids,
        continued_from_provider_ancestor=continued_from_provider_ancestor,
        require_coordination_ready=require_coordination_ready,
        note=note or f"controlled continuation from {from_task_id or eff_from_sid}",
    )
    return {
        **handoff_res,
        "command": "task.continue",
        "controller_allocation_id": ctrl_alloc_id,
        "controller_lifecycle": ctrl_lifecycle,
        "lease_recovery_status": lease_recovery_status,
        "reference_handoff": ref_handoff_info,
    }


# ---------------------------------------------------------------------------
# Unified Artifact Delivery, Cross-Mode Submit, Legacy Adopt & Idempotent Retry
# ---------------------------------------------------------------------------


def _deliveries_dir(gov_root: Path) -> Path:
    return gov_root / "deliveries"


def _delivery_paths(gov_root: Path, delivery_id: str) -> tuple[Path, Path, Path, Path, Path]:
    did = _validate_gov_id(delivery_id, field_name="delivery_id", code="INVALID_DELIVERY_ID")
    ddir = _deliveries_dir(gov_root) / did
    return ddir, ddir / "manifest.json", ddir / "audit.jsonl", ddir / "lock", ddir / "payload"


def _open_regular_file_no_symlinks(
    path: Path,
    *,
    missing_code: str = "DELIVER_SOURCE_MISSING",
    invalid_code: str = "DELIVER_INVALID_SOURCE",
) -> tuple[int, os.stat_result]:
    """Open ONE absolute regular file via chained ``dir_fd`` + ``O_NOFOLLOW | O_NONBLOCK`` from ``/``."""
    if not path.is_absolute():
        raise GovernanceError(invalid_code, f"source path must be absolute: {path}")
    raw_str = str(path)
    if "\x00" in raw_str:
        raise GovernanceError(invalid_code, f"NUL byte refused in source path: {path!r}")
    parts = [p for p in path.parts[1:] if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise GovernanceError(invalid_code, f"path traversal component refused in source path: {path}")

    parent_fd, _parent_st = _open_dir_no_symlinks(path.parent, invalid_code=missing_code)
    try:
        leaf = parts[-1]
        try:
            lst = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise GovernanceError(missing_code, f"source file not found: {path}") from exc
        except OSError as exc:
            raise GovernanceError(invalid_code, f"cannot inspect source file {path}: {exc}") from exc
        if stat.S_ISLNK(lst.st_mode):
            raise GovernanceError("DELIVER_SYMLINK_REFUSED", f"symlink refused as delivery source: {path}")
        if not stat.S_ISREG(lst.st_mode):
            raise GovernanceError("DELIVER_UNSAFE_FILE_TYPE", f"delivery source must be a regular file: {path}")
        if lst.st_uid != os.getuid():
            raise GovernanceError("ARTIFACT_OWNERSHIP_INVALID", f"source file UID mismatch: {path}")
        if lst.st_nlink > 1:
            raise GovernanceError(
                "DELIVER_HARDLINK_REFUSED",
                f"hardlinked file refused (st_nlink={lst.st_nlink}): {path}",
            )
        try:
            fd = os.open(leaf, os.O_RDONLY | _O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC, dir_fd=parent_fd)
        except FileNotFoundError as exc:
            raise GovernanceError(missing_code, f"source file disappeared while opening: {path}") from exc
        except OSError as exc:
            raise GovernanceError("DELIVER_TOCTOU_REFUSED", f"cannot safely open source file {path}: {exc}") from exc
        try:
            fst = os.fstat(fd)
            if (
                not stat.S_ISREG(fst.st_mode)
                or fst.st_uid != os.getuid()
                or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino)
            ):
                raise GovernanceError("DELIVER_TOCTOU_REFUSED", f"file identity changed while opening: {path}")
            if fst.st_nlink > 1:
                raise GovernanceError("DELIVER_HARDLINK_REFUSED", f"hardlinked file refused: {path}")
            return fd, fst
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(parent_fd)


def _safe_read_and_hash_single_file(
    path: Path,
    *,
    max_file_bytes: int,
    extra_forbidden_roots: tuple[Path, ...] = (),
    scan_content: bool = True,
    forbid_git_markers: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Read ONE regular file strictly with chained ``dir_fd`` + ``O_NOFOLLOW | O_NONBLOCK``."""
    fd, fst = _open_regular_file_no_symlinks(path)
    try:
        if fst.st_size > max_file_bytes:
            raise GovernanceError(
                "DELIVER_FILE_TOO_LARGE",
                f"file exceeds max_file_bytes ({fst.st_size} > {max_file_bytes}): {path}",
            )
        if is_protected_or_sensitive_path(path, extra_forbidden_roots=extra_forbidden_roots):
            raise GovernanceError("SENSITIVE_CONTENT_BLOCKED", f"protected/sensitive host path refused: {path}")
        if ".git" in path.parts:
            raise GovernanceError("DELIVER_INVALID_SOURCE", f"refusing file inside .git metadata: {path}")
        if forbid_git_markers and rw._has_git_checkout_marker(path.parent):
            raise GovernanceError(
                "GOVERNED_PATH_FORBIDDEN",
                f"direct host adoption from Git repository checkout refused: {path}",
            )
        buf = bytearray()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_file_bytes:
                raise GovernanceError("DELIVER_FILE_TOO_LARGE", f"file grew beyond max_file_bytes: {path}")
    finally:
        os.close(fd)

    raw = bytes(buf)
    if scan_content:
        scan_bytes_for_sensitive_or_protected_data(raw, path.name)

    meta = {
        "relative_path": path.name,
        "source_path": str(path),
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "md5": hashlib.md5(raw, usedforsecurity=False).hexdigest(),
        "source_dev": fst.st_dev,
        "source_ino": fst.st_ino,
        "source_mtime_ns": fst.st_mtime_ns,
    }
    return raw, meta


def _safe_walk_and_collect_under_root(
    allowed_root: Path,
    source_rel: str,
    *,
    max_file_bytes: int,
    max_total_bytes: int,
    extra_forbidden_roots: tuple[Path, ...] = (),
    scan_content: bool = True,
) -> list[tuple[bytes, dict[str, Any]]]:
    """Collect file(s) strictly inside ``allowed_root`` via ``dir_fd`` + ``O_NOFOLLOW | O_NONBLOCK``."""
    if not source_rel or "\x00" in source_rel or source_rel.startswith("/"):
        raise GovernanceError("DELIVER_INVALID_SOURCE", f"source must be a clean relative path: {source_rel!r}")
    parts = [p for p in source_rel.split("/") if p]
    if not parts or any(p in {".", "..", ".git"} for p in parts):
        raise GovernanceError("DELIVER_INVALID_SOURCE", f"path traversal or .git refused in source: {source_rel!r}")

    collected: list[tuple[bytes, dict[str, Any]]] = []
    running_total = [0]

    def _collect_file(parent_fd: int, name: str, rel_upload: Path, host_path: Path, expected_dev: int) -> None:
        if name == ".git" or is_protected_or_sensitive_path(
            host_path, extra_forbidden_roots=extra_forbidden_roots
        ):
            raise GovernanceError("SENSITIVE_CONTENT_BLOCKED", f"sensitive/protected path refused: {rel_upload}")
        st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode):
            raise GovernanceError("DELIVER_SYMLINK_REFUSED", f"symlink refused during submission: {rel_upload}")
        if not stat.S_ISREG(st.st_mode):
            raise GovernanceError("DELIVER_UNSAFE_FILE_TYPE", f"non-regular file refused: {rel_upload}")
        if st.st_uid != os.getuid():
            raise GovernanceError("ARTIFACT_OWNERSHIP_INVALID", f"file UID mismatch: {rel_upload}")
        if st.st_dev != expected_dev:
            raise GovernanceError("DELIVER_CROSS_DEVICE_REFUSED", f"cross-device entry refused: {rel_upload}")
        if st.st_nlink > 1:
            raise GovernanceError(
                "DELIVER_HARDLINK_REFUSED",
                f"hardlinked file refused (st_nlink={st.st_nlink}): {rel_upload}",
            )
        if st.st_size > max_file_bytes:
            raise GovernanceError(
                "DELIVER_FILE_TOO_LARGE",
                f"file exceeds max_file_bytes ({st.st_size} > {max_file_bytes}): {rel_upload}",
            )
        fd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC, dir_fd=parent_fd)
        try:
            fst = os.fstat(fd)
            if (
                not stat.S_ISREG(fst.st_mode)
                or fst.st_uid != os.getuid()
                or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)
            ):
                raise GovernanceError("DELIVER_TOCTOU_REFUSED", f"file identity changed while staging: {rel_upload}")
            if fst.st_nlink > 1:
                raise GovernanceError("DELIVER_HARDLINK_REFUSED", f"hardlinked file refused: {rel_upload}")
            buf = bytearray()
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_file_bytes:
                    raise GovernanceError("DELIVER_FILE_TOO_LARGE", f"file grew beyond limit: {rel_upload}")
        finally:
            os.close(fd)
        raw = bytes(buf)
        running_total[0] += len(raw)
        if running_total[0] > max_total_bytes:
            raise GovernanceError(
                "DELIVER_TOTAL_TOO_LARGE",
                f"delivery total exceeds max_total_bytes ({running_total[0]} > {max_total_bytes})",
            )
        if scan_content:
            scan_bytes_for_sensitive_or_protected_data(raw, rel_upload.as_posix())
        collected.append(
            (
                raw,
                {
                    "relative_path": rel_upload.as_posix(),
                    "source_path": str(host_path),
                    "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "md5": hashlib.md5(raw, usedforsecurity=False).hexdigest(),
                    "source_dev": fst.st_dev,
                    "source_ino": fst.st_ino,
                    "source_mtime_ns": fst.st_mtime_ns,
                },
            )
        )

    def _open_verified_subdir(parent_fd: int, name: str, st: os.stat_result, label: str) -> int:
        if st.st_uid != os.getuid():
            raise GovernanceError("ARTIFACT_OWNERSHIP_INVALID", f"directory UID mismatch: {label}")
        sub_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=parent_fd)
        sub_st = os.fstat(sub_fd)
        if (
            not stat.S_ISDIR(sub_st.st_mode)
            or sub_st.st_uid != os.getuid()
            or (sub_st.st_dev, sub_st.st_ino) != (st.st_dev, st.st_ino)
        ):
            os.close(sub_fd)
            raise GovernanceError("DELIVER_TOCTOU_REFUSED", f"directory identity changed while walking: {label}")
        return sub_fd

    def _walk_dir(dir_fd: int, rel_prefix: Path, host_dir: Path, expected_dev: int) -> None:
        for name in sorted(os.listdir(dir_fd)):
            if name == ".git":
                raise GovernanceError("DELIVER_INVALID_SOURCE", "refusing .git subtree inside delivery directory")
            rel_entry = rel_prefix / name if rel_prefix.parts else Path(name)
            host_entry = host_dir / name
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise GovernanceError("DELIVER_SYMLINK_REFUSED", f"symlink refused: {rel_entry}")
            if st.st_dev != expected_dev:
                raise GovernanceError("DELIVER_CROSS_DEVICE_REFUSED", f"cross-device entry refused: {rel_entry}")
            if stat.S_ISDIR(st.st_mode):
                sub_fd = _open_verified_subdir(dir_fd, name, st, str(rel_entry))
                try:
                    _walk_dir(sub_fd, rel_entry, host_entry, expected_dev)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                _collect_file(dir_fd, name, rel_entry, host_entry, expected_dev)
            else:
                raise GovernanceError("DELIVER_UNSAFE_FILE_TYPE", f"unsupported entry in tree: {rel_entry}")

    root_fd, root_stat = _open_dir_no_symlinks(allowed_root)
    try:
        if root_stat.st_uid != os.getuid():
            raise GovernanceError("ARTIFACT_OWNERSHIP_INVALID", f"allowed source root UID mismatch: {allowed_root}")
        cur_fd = root_fd
        cur_host = allowed_root
        owned: list[int] = []
        try:
            for idx, part in enumerate(parts):
                st = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    raise GovernanceError("DELIVER_SYMLINK_REFUSED", f"symlink refused in source: {'/'.join(parts[: idx + 1])}")
                if st.st_dev != root_stat.st_dev:
                    raise GovernanceError("DELIVER_CROSS_DEVICE_REFUSED", f"cross-device entry refused: {part}")
                cur_host = cur_host / part
                if idx < len(parts) - 1:
                    if not stat.S_ISDIR(st.st_mode):
                        raise GovernanceError("DELIVER_INVALID_SOURCE", f"non-directory component: {part}")
                    nxt = _open_verified_subdir(cur_fd, part, st, part)
                    owned.append(nxt)
                    cur_fd = nxt
                else:
                    if stat.S_ISREG(st.st_mode):
                        _collect_file(cur_fd, part, Path(part), cur_host, root_stat.st_dev)
                    elif stat.S_ISDIR(st.st_mode):
                        sub_fd = _open_verified_subdir(cur_fd, part, st, part)
                        owned.append(sub_fd)
                        _walk_dir(sub_fd, Path(), cur_host, root_stat.st_dev)
                    else:
                        raise GovernanceError("DELIVER_UNSAFE_FILE_TYPE", f"unsupported file type: {source_rel}")
        finally:
            for fd in reversed(owned):
                os.close(fd)
    except FileNotFoundError as exc:
        raise GovernanceError("DELIVER_SOURCE_MISSING", f"delivery source not found: {source_rel}") from exc
    except OSError as exc:
        raise GovernanceError("DELIVER_INVALID_SOURCE", f"failed safely reading delivery source {source_rel!r}: {exc}") from exc
    finally:
        os.close(root_fd)

    if not collected:
        raise GovernanceError("DELIVER_EMPTY_SOURCE", f"no regular files found under {source_rel!r}")
    return collected


def _write_sealed_payload(payload_dir: Path, items: list[tuple[bytes, dict[str, Any]]]) -> list[dict[str, Any]]:
    old_umask = os.umask(0o077)
    try:
        payload_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    finally:
        os.umask(old_umask)
    files_meta: list[dict[str, Any]] = []
    for raw, meta in items:
        dest = payload_dir / meta["relative_path"]
        rw._write_sealed_file(dest, raw)
        files_meta.append(meta)
    rw._seal_readonly_tree(payload_dir)
    return files_meta


def _verify_sealed_payload(
    payload_dir: Path, expected_files: list[dict[str, Any]]
) -> list[tuple[bytes, dict[str, Any]]]:
    """Re-read and cryptographically verify every sealed ``0400`` file via ``dir_fd``; return verified bytes."""
    try:
        pdir_fd, pdir_st = _open_dir_no_symlinks(payload_dir, invalid_code="ARTIFACT_CONTENT_MODIFIED")
    except GovernanceError as exc:
        raise GovernanceError(
            "ARTIFACT_CONTENT_MODIFIED",
            f"sealed delivery payload directory missing/unsafe: {payload_dir} ({exc.reason})",
        ) from exc
    try:
        if pdir_st.st_uid != os.getuid() or (pdir_st.st_mode & 0o777) != 0o500:
            raise GovernanceError(
                "ARTIFACT_CONTENT_MODIFIED",
                f"sealed delivery payload directory owner/mode invalid: {payload_dir}",
            )
        verified: list[tuple[bytes, dict[str, Any]]] = []
        for item in expected_files:
            rel = str(item["relative_path"])
            parts = [p for p in rel.split("/") if p]
            if not parts or any(p in {".", ".."} for p in parts):
                raise GovernanceError("ARTIFACT_CONTENT_MODIFIED", f"invalid relative_path in delivery manifest: {rel!r}")
            cur_fd = pdir_fd
            owned: list[int] = []
            try:
                for sub in parts[:-1]:
                    try:
                        dst = os.stat(sub, dir_fd=cur_fd, follow_symlinks=False)
                    except OSError as exc:
                        raise GovernanceError("ARTIFACT_CONTENT_MODIFIED", f"sealed payload dir missing: {rel}") from exc
                    if stat.S_ISLNK(dst.st_mode):
                        raise GovernanceError("DELIVER_SYMLINK_REFUSED", f"symlink found in sealed payload: {rel}")
                    if not stat.S_ISDIR(dst.st_mode) or dst.st_dev != pdir_st.st_dev or dst.st_uid != os.getuid():
                        raise GovernanceError("ARTIFACT_CONTENT_MODIFIED", f"sealed payload subdir invalid: {rel}")
                    nxt = os.open(sub, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
                    owned.append(nxt)
                    nst = os.fstat(nxt)
                    if (nst.st_dev, nst.st_ino) != (dst.st_dev, dst.st_ino) or (nst.st_mode & 0o777) != 0o500:
                        raise GovernanceError("ARTIFACT_CONTENT_MODIFIED", f"sealed payload subdir mode/id invalid: {rel}")
                    cur_fd = nxt
                leaf = parts[-1]
                try:
                    lst = os.stat(leaf, dir_fd=cur_fd, follow_symlinks=False)
                except OSError as exc:
                    raise GovernanceError("ARTIFACT_CONTENT_MODIFIED", f"sealed payload file missing: {rel}") from exc
                if stat.S_ISLNK(lst.st_mode):
                    raise GovernanceError("DELIVER_SYMLINK_REFUSED", f"symlink found in sealed payload: {rel}")
                try:
                    fd = os.open(leaf, os.O_RDONLY | _O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC, dir_fd=cur_fd)
                except OSError as exc:
                    raise GovernanceError("ARTIFACT_CONTENT_MODIFIED", f"cannot open sealed payload file {rel}: {exc}") from exc
                try:
                    fst = os.fstat(fd)
                    if (
                        not stat.S_ISREG(fst.st_mode)
                        or fst.st_uid != os.getuid()
                        or fst.st_dev != pdir_st.st_dev
                        or fst.st_nlink != 1
                        or (fst.st_mode & 0o777) != 0o400
                        or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino)
                    ):
                        raise GovernanceError("ARTIFACT_CONTENT_MODIFIED", f"sealed payload file attributes invalid: {rel}")
                    exp_bytes = int(item["bytes"])
                    buf = bytearray()
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        if len(buf) > exp_bytes:
                            raise GovernanceError("ARTIFACT_CONTENT_MODIFIED", f"sealed payload grew beyond manifest size: {rel}")
                finally:
                    os.close(fd)
            finally:
                for ofd in reversed(owned):
                    os.close(ofd)
            raw = bytes(buf)
            actual_sha = hashlib.sha256(raw).hexdigest()
            actual_md5 = hashlib.md5(raw, usedforsecurity=False).hexdigest()
            if (
                len(raw) != int(item["bytes"])
                or actual_sha != str(item["sha256"])
                or actual_md5 != str(item["md5"])
            ):
                raise GovernanceError(
                    "ARTIFACT_CONTENT_MODIFIED",
                    f"sealed payload digest/size mismatch for {rel}: expected bytes={item['bytes']} sha256={item['sha256'][:12]}, "
                    f"observed bytes={len(raw)} sha256={actual_sha[:12]}",
                )
            scan_bytes_for_sensitive_or_protected_data(raw, rel)
            verified.append((raw, item))
        return verified
    finally:
        os.close(pdir_fd)


def _verify_original_sources_unchanged(
    expected_files: list[dict[str, Any]], *, allow_missing_source: bool = False
) -> None:
    """Detect post-adoption / post-submission replacement or mutation of the original source file(s).

    If ``allow_missing_source`` is True, a deleted original source file is tolerated (allowing
    delivery from the already-verified sealed ``0400`` copy), but any existing original file is
    ALWAYS checked for symlink/hardlink replacement and exact byte + SHA-256 identity.
    """
    for item in expected_files:
        src_raw = item.get("source_path")
        if not isinstance(src_raw, str) or not src_raw:
            continue
        src_path = Path(src_raw)
        try:
            fd, fst = _open_regular_file_no_symlinks(
                src_path,
                missing_code="ARTIFACT_SOURCE_MISSING",
                invalid_code="ARTIFACT_SOURCE_REPLACED",
            )
        except GovernanceError as exc:
            if exc.code == "ARTIFACT_SOURCE_MISSING" and allow_missing_source:
                continue
            raise GovernanceError(
                "ARTIFACT_SOURCE_REPLACED",
                f"original source file verification failed ({exc.code}): {exc.reason}",
            ) from exc
        exp_bytes = int(item["bytes"])
        try:
            if fst.st_size != exp_bytes:
                raise GovernanceError(
                    "ARTIFACT_SOURCE_REPLACED",
                    f"original source file size changed after adoption/submission: {src_path} "
                    f"(expected={exp_bytes}, actual={fst.st_size})",
                )
            h_sha = hashlib.sha256()
            size = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > exp_bytes:
                    raise GovernanceError(
                        "ARTIFACT_SOURCE_REPLACED",
                        f"original source file grew beyond expected size: {src_path}",
                    )
                h_sha.update(chunk)
        finally:
            os.close(fd)
        if size != exp_bytes or h_sha.hexdigest() != str(item["sha256"]):
            raise GovernanceError(
                "ARTIFACT_SOURCE_REPLACED",
                f"original source file content changed after adoption/submission: {src_path} "
                f"(expected sha256={item['sha256'][:12]}, actual={h_sha.hexdigest()[:12]})",
            )


def load_and_verify_delivery(config: GovernanceConfig, delivery_id: str) -> tuple[dict[str, Any], bytes, Path, Path, Path, Path]:
    did = _validate_gov_id(delivery_id, field_name="delivery_id", code="INVALID_DELIVERY_ID")
    ddir, mpath, apath, lpath, pdir = _delivery_paths(config.governance_root, did)
    key = _read_gov_key(config.governance_root)
    try:
        record = rw._read_json_safe(
            mpath,
            missing_code="DELIVERY_NOT_FOUND",
            unsafe_code="DELIVERY_AUTH_INVALID",
            corrupt_code="DELIVERY_AUTH_INVALID",
        )
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc

    if (
        record.get("contract") != ARTIFACT_DELIVERY_CONTRACT
        or record.get("schema_version") != GOVERNANCE_SCHEMA_VERSION
        or record.get("delivery_id") != did
        or record.get("owner_uid") != os.getuid()
    ):
        raise GovernanceError("DELIVERY_AUTH_INVALID", f"delivery metadata/UID invalid: {did!r}")
    stored_mac = record.get("delivery_mac")
    expected_mac = _compute_record_mac(key, record, "delivery_mac")
    if not isinstance(stored_mac, str) or not hmac.compare_digest(stored_mac, expected_mac):
        raise GovernanceError("DELIVERY_AUTH_INVALID", f"delivery record HMAC verification failed: {did!r}")
    return record, key, mpath, apath, lpath, pdir


def _sign_and_write_delivery(mpath: Path, record: dict[str, Any], key: bytes) -> None:
    record["record_version"] = int(record.get("record_version", 0)) + 1
    record["delivery_mac"] = _compute_record_mac(key, record, "delivery_mac")
    rw._atomic_write_json(mpath, record)


def _validate_allowed_source_root(
    path_str: str,
    *,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
    invalid_code: str = "DELIVER_INVALID_SOURCE",
) -> Path:
    """Validate an admitted source root without calling ``.resolve()`` before symlink checks."""
    cand = Path(path_str)
    fd, st = _open_dir_no_symlinks(cand, invalid_code=invalid_code)
    os.close(fd)
    if st.st_uid != os.getuid():
        raise GovernanceError("ARTIFACT_OWNERSHIP_INVALID", f"allowed source root UID mismatch: {cand}")
    if expected_dev is not None and expected_ino is not None and (st.st_dev, st.st_ino) != (expected_dev, expected_ino):
        raise GovernanceError(
            "DELIVER_TOCTOU_REFUSED",
            f"admitted source root identity changed since admission: {cand}",
        )
    return cand


def _resolve_admitted_task_source_roots(
    config: GovernanceConfig,
    task: dict[str, Any],
    *,
    allow_research_workspace: bool = False,
    verify_workspace_idle: bool = False,
) -> dict[str, Any]:
    """Validate formal ``task-admission/v1`` state & resolve authorized source roots.

    Single authoritative parser shared by ``submit_task_artifact`` and controlled delivery
    requests. Uses ONLY formal fields (``task_mode``, ``write_scope.{outbox_dir,outbox_dev,
    outbox_ino}``, ``repository_scope.worktree_path``, ``research_workspace_scope``).
    Supports historical tasks where ``outbox_dev``/``outbox_ino`` were both ``None`` while
    still enforcing ``O_NOFOLLOW`` + UID checks; when dev/ino are recorded, exact
    ``(st_dev, st_ino)`` match is mandatory to catch directory replacement.
    """
    tid = str(task.get("task_id") or "")
    state = str(task.get("state") or "")
    if state not in DELIVERABLE_TASK_STATES:
        raise GovernanceError(
            "TASK_STATE_NOT_DELIVERABLE",
            f"task {tid!r} is in non-deliverable state {state!r} "
            f"(allowed: {sorted(DELIVERABLE_TASK_STATES)})",
        )

    mode = str(task.get("task_mode") or "")
    if mode not in TASK_MODES:
        raise GovernanceError("INVALID_MODE", f"unsupported or missing task_mode in task {tid!r}: {mode!r}")

    write_scope = task.get("write_scope") or {}
    if not isinstance(write_scope, dict):
        raise GovernanceError("TASK_AUTH_INVALID", f"task {tid!r} has malformed write_scope")

    outbox_str = write_scope.get("outbox_dir")
    raw_dev = write_scope.get("outbox_dev")
    raw_ino = write_scope.get("outbox_ino")
    exp_dev: int | None = None
    exp_ino: int | None = None
    if raw_dev is not None or raw_ino is not None:
        if type(raw_dev) is not int or type(raw_ino) is not int:
            raise GovernanceError("TASK_AUTH_INVALID", f"task {tid!r} has invalid outbox_dev/outbox_ino metadata")
        exp_dev = raw_dev
        exp_ino = raw_ino

    outbox_root: Path | None = None
    worktree_root: Path | None = None
    workspace_root: Path | None = None
    roots: list[Path] = []

    if mode == "research-workspace":
        if not allow_research_workspace:
            raise GovernanceError(
                "UNTRUSTED_CALLER_CONTEXT",
                f"research-workspace task {tid!r} must use Research Workspace/Job delivery, not controlled delivery",
            )
        ws_scope = task.get("research_workspace_scope")
        if not isinstance(ws_scope, dict) or not ws_scope.get("workspace_id"):
            raise GovernanceError("TASK_AUTH_INVALID", f"research-workspace task {tid!r} missing workspace scope")
        ws_id = str(ws_scope["workspace_id"])
        try:
            ws_rec, _wk, _mp, _ap, _lp = rw.load_and_verify_workspace(
                config.storage, ws_id, verify_readonly_snapshot=False
            )
            if ws_rec["state"] == "ARCHIVED":
                raise GovernanceError("WORKSPACE_ARCHIVED", f"workspace {ws_id!r} is ARCHIVED")
            if verify_workspace_idle:
                rw._require_no_conflicting_active_session(ws_rec)
                if ws_rec.get("active_execution") is not None or ws_rec.get("active_delivery") is not None:
                    raise GovernanceError(
                        "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED",
                        f"workspace {ws_id!r} has active execution or delivery; wait or recover first",
                    )
        except rw.WorkspaceError as exc:
            raise GovernanceError(exc.code, exc.reason) from exc
        workspace_root = _validate_allowed_source_root(str(ws_rec["work_dir"]))
        roots.append(workspace_root)
    elif mode == "canonical-readonly":
        if not isinstance(outbox_str, str) or not outbox_str:
            raise GovernanceError(
                "OUTBOX_NOT_ADMITTED",
                f"canonical-readonly task {tid!r} has no admitted artifact outbox directory",
            )
        outbox_root = _validate_allowed_source_root(
            outbox_str,
            expected_dev=exp_dev,
            expected_ino=exp_ino,
            invalid_code="OUTBOX_UNSAFE",
        )
        roots.append(outbox_root)
    elif mode == "managed-worktree":
        if isinstance(outbox_str, str) and outbox_str:
            outbox_root = _validate_allowed_source_root(
                outbox_str,
                expected_dev=exp_dev,
                expected_ino=exp_ino,
                invalid_code="OUTBOX_UNSAFE",
            )
            roots.append(outbox_root)
        repo_scope = task.get("repository_scope") or {}
        wt_str = repo_scope.get("worktree_path") if isinstance(repo_scope, dict) else None
        if isinstance(wt_str, str) and wt_str:
            worktree_root = _validate_allowed_source_root(wt_str)
            roots.append(worktree_root)
        if not roots:
            raise GovernanceError(
                "DELIVER_SOURCE_OUTSIDE_SCOPE",
                f"managed-worktree task {tid!r} has no authorized deliverable source root",
            )

    return {
        "task_id": tid,
        "task_mode": mode,
        "outbox_root": outbox_root,
        "worktree_root": worktree_root,
        "workspace_root": workspace_root,
        "roots": roots,
    }


def _relative_source_exists_under_dir(root_dir: Path, source_parts: list[str]) -> bool:
    """Check whether clean ``source_parts`` exist under ``root_dir`` strictly via ``dir_fd`` + ``O_NOFOLLOW``."""
    try:
        cur_fd, root_st = _open_dir_no_symlinks(root_dir)
    except GovernanceError:
        return False
    owned: list[int] = [cur_fd]
    try:
        for idx, part in enumerate(source_parts):
            try:
                st = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
            except OSError:
                return False
            if stat.S_ISLNK(st.st_mode) or st.st_dev != root_st.st_dev:
                return False
            if idx < len(source_parts) - 1:
                if not stat.S_ISDIR(st.st_mode):
                    return False
                try:
                    nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
                except OSError:
                    return False
                owned.append(nxt)
                cur_fd = nxt
            else:
                return stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)
        return False
    finally:
        for fd in reversed(owned):
            with suppress(OSError):
                os.close(fd)


def submit_task_artifact(
    config: GovernanceConfig,
    *,
    task_id: str,
    source: str,
    source_root_kind: str = "auto",
    destination: str | None = None,
    drive_grant_id: str | None = None,
    drive_grant_prefix: str | None = None,
    drive_folder_id: str | None = None,
    delivery_id: str | None = None,
    note: str = "",
) -> dict[str, Any]:
    """Submit artifact(s) from an admitted task (any of the 3 modes) into immutable delivery staging."""
    caller = _ensure_trusted_host_caller(config)
    # Validate relative source syntax FIRST before inspecting any filesystem root.
    if not source or "\x00" in source or source.startswith("/"):
        raise GovernanceError("DELIVER_INVALID_SOURCE", f"source must be a clean relative path: {source!r}")
    source_parts = [p for p in source.split("/") if p]
    if not source_parts or any(p in {".", "..", ".git"} for p in source_parts):
        raise GovernanceError("DELIVER_INVALID_SOURCE", f"path traversal or .git refused in source: {source!r}")

    task = load_and_verify_task(config, task_id)
    resolved_roots = _resolve_admitted_task_source_roots(
        config,
        task,
        allow_research_workspace=True,
        verify_workspace_idle=True,
    )
    mode = str(resolved_roots["task_mode"])

    # Determine strictly allowed delivery source root for this mode (symlink-free, no premature .resolve()).
    allowed_root: Path
    if mode == "research-workspace":
        ws_root = resolved_roots["workspace_root"]
        assert ws_root is not None
        allowed_root = ws_root
    elif mode == "canonical-readonly":
        ob_root = resolved_roots["outbox_root"]
        assert ob_root is not None
        allowed_root = ob_root
    elif mode == "managed-worktree":
        outbox_validated: Path | None = resolved_roots["outbox_root"]
        wt_validated: Path | None = resolved_roots["worktree_root"]
        if source_root_kind == "outbox":
            if outbox_validated is None:
                raise GovernanceError("OUTBOX_NOT_ADMITTED", f"task {task_id!r} has no outbox directory")
            allowed_root = outbox_validated
        elif source_root_kind in {"worktree", "auto"}:
            if (
                source_root_kind == "auto"
                and outbox_validated is not None
                and _relative_source_exists_under_dir(outbox_validated, source_parts)
            ):
                allowed_root = outbox_validated
            else:
                if wt_validated is None:
                    raise GovernanceError("TASK_AUTH_INVALID", f"managed-worktree task {task_id!r} missing worktree_path")
                allowed_root = wt_validated
        else:
            raise GovernanceError("DELIVER_INVALID_SOURCE", f"unsupported source_root_kind: {source_root_kind!r}")
    else:
        raise GovernanceError("INVALID_MODE", f"unsupported task mode: {mode!r}")

    # Resolve Drive authorization; refuse overriding a Drive grant already bound at admission!
    task_deliv = task.get("artifact_delivery") or {}
    bound_fid = task_deliv.get("target_folder_id")
    bound_remote = task_deliv.get("remote")
    bound_prefix = task_deliv.get("allowed_prefix")

    eff_gid = drive_grant_id or task_deliv.get("drive_grant_id")
    eff_prefix = drive_grant_prefix
    eff_fid = drive_folder_id
    if not eff_gid and not eff_prefix and bound_remote and bound_prefix:
        eff_prefix = f"{bound_remote}{bound_prefix}"
        eff_fid = eff_fid or bound_fid
    eff_dest = destination or task_deliv.get("destination")

    grant_dict, resolved_gid, norm_dest, live_warn = _resolve_drive_authorization(
        config,
        mode=mode,
        drive_grant_id=eff_gid,
        drive_grant_prefix=eff_prefix,
        drive_folder_id=eff_fid,
        destination=eff_dest,
        verify_live=False,  # Live verification runs during execute; submit may happen while offline/degraded!
    )
    if bound_fid and (
        grant_dict["remote"] != bound_remote
        or grant_dict["allowed_prefix"] != bound_prefix
        or grant_dict["target_folder_id"] != bound_fid
    ):
        raise GovernanceError(
            "DRIVE_DESTINATION_OUT_OF_SCOPE",
            f"cannot override task {task_id!r} bound Drive grant ({bound_remote}{bound_prefix}, folder_id={bound_fid})",
        )

    assert norm_dest is not None
    _norm_d, remote, sub_rel, target_fid = _validate_gov_destination(norm_dest, grant_dict)

    extra_forbidden = (config.governance_root, config.storage.state_root)
    collected = _safe_walk_and_collect_under_root(
        allowed_root,
        source,
        max_file_bytes=int(grant_dict["max_file_bytes"]),
        max_total_bytes=int(grant_dict["max_total_bytes"]),
        extra_forbidden_roots=extra_forbidden,
        scan_content=bool(grant_dict.get("require_secret_scan", True)),
    )

    did = _validate_gov_id(
        delivery_id or f"dlv-{secrets.token_hex(6)}",
        field_name="delivery_id",
        code="INVALID_DELIVERY_ID",
    )
    ddir, mpath, apath, _lpath, pdir = _delivery_paths(config.governance_root, did)
    key = _ensure_gov_key(config.governance_root)
    reg_lock = config.governance_root / "deliveries" / "registry.lock"
    with rw._file_lock(reg_lock):
        if ddir.exists() or ddir.is_symlink():
            raise GovernanceError("DELIVERY_ALREADY_EXISTS", f"delivery_id {did!r} already exists")
        _ensure_gov_private_dir(ddir, create=True)

    try:
        sealed_files = _write_sealed_payload(pdir, collected)
        now = rw._now_iso()
        record: dict[str, Any] = {
            "schema_version": GOVERNANCE_SCHEMA_VERSION,
            "contract": ARTIFACT_DELIVERY_CONTRACT,
            "record_version": 0,
            "delivery_id": did,
            "kind": "task-submission",
            "status": "SUBMITTED",
            "owner_uid": os.getuid(),
            "created_at": now,
            "updated_at": now,
            "submitted_by": caller,
            "task_id": task_id,
            "session_id": task["session_id"],
            "client_id": task["client_id"],
            "source_mode": mode,
            "allowed_source_root": str(allowed_root),
            "source_spec": source,
            "provenance": {
                "task_id": task_id,
                "session_id": task["session_id"],
                "client_id": task["client_id"],
                "task_mode": mode,
                "repository_scope": task.get("repository_scope"),
                "workspace_id": (task.get("research_workspace_scope") or {}).get("workspace_id"),
            },
            "drive_grant_id": resolved_gid,
            "drive_grant": grant_dict,
            "correlation_refs": _build_correlation_refs(
                source_mode=mode,
                allocation_id=(task.get("repository_scope") or {}).get("allocation_id"),
                task_key=(task.get("repository_scope") or {}).get("task_key"),
                authority_key=(task.get("repository_scope") or {}).get("authority_key"),
                worktree_path=(task.get("repository_scope") or {}).get("worktree_path"),
                drive_grant_id=resolved_gid,
                drive_grant_sha256=rw.compute_grant_sha256(grant_dict),
                target_folder_id=target_fid,
            ),
            "destination": norm_dest,
            "remote": remote,
            "sub_rel": sub_rel,
            "target_folder_id": target_fid,
            "files": sealed_files,
            "attempt_count": 0,
            "active_operation": None,
            "receipts": [],
            "final_receipt": None,
            "note": note,
        }
        _sign_and_write_delivery(mpath, record, key)
        _append_gov_audit(
            apath,
            key,
            {
                "at": now,
                "event": "delivery_submit",
                "delivery_id": did,
                "task_id": task_id,
                "session_id": task["session_id"],
                "source_mode": mode,
                "destination": norm_dest,
                "target_folder_id": target_fid,
                "file_count": len(sealed_files),
            },
        )
    except Exception:
        rw._unseal_and_remove_tree(ddir)
        raise

    _update_task_record(
        config,
        task_id,
        lambda rec: rec["artifact_delivery"]["delivery_ids"].append(did),
        audit_event="task_delivery_submitted",
        audit_extra={"delivery_id": did, "destination": norm_dest},
    )
    return {
        "ok": True,
        "command": "deliver.submit",
        "delivery": record,
        "live_warning": live_warn,
    }


def adopt_legacy_artifact(
    config: GovernanceConfig,
    *,
    source_file: Path,
    expected_bytes: int,
    expected_sha256: str,
    expected_md5: str | None = None,
    origin_task_id: str,
    origin_session_id: str,
    origin_client_id: str = "agy",
    origin_mode: str = "legacy-canonical-readonly",
    origin_source: str = "",
    drive_grant_id: str | None = None,
    drive_grant_prefix: str | None = None,
    drive_folder_id: str | None = None,
    destination: str | None = None,
    delivery_id: str | None = None,
    note: str = "",
) -> dict[str, Any]:
    """Explicitly adopt ONE existing deliverable from a legacy/wrong-mode session without modifying it."""
    return _adopt_artifact(
        config,
        caller=_ensure_trusted_host_caller(config),
        source_file=source_file,
        expected_bytes=expected_bytes,
        expected_sha256=expected_sha256,
        expected_md5=expected_md5,
        origin_task_id=origin_task_id,
        origin_session_id=origin_session_id,
        origin_client_id=origin_client_id,
        origin_mode=origin_mode,
        origin_source=origin_source,
        drive_grant_id=drive_grant_id,
        drive_grant_prefix=drive_grant_prefix,
        drive_folder_id=drive_folder_id,
        destination=destination,
        delivery_id=delivery_id,
        note=note,
    )


def _adopt_artifact(
    config: GovernanceConfig,
    *,
    caller: dict[str, Any],
    source_file: Path,
    expected_bytes: int,
    expected_sha256: str,
    expected_md5: str | None = None,
    origin_task_id: str,
    origin_session_id: str,
    origin_client_id: str = "agy",
    origin_mode: str = "legacy-canonical-readonly",
    origin_source: str = "",
    drive_grant_id: str | None = None,
    drive_grant_prefix: str | None = None,
    drive_folder_id: str | None = None,
    destination: str | None = None,
    delivery_id: str | None = None,
    note: str = "",
) -> dict[str, Any]:
    if expected_bytes < 1:
        raise GovernanceError("INVALID_ARTIFACT_IDENTITY", "--expected-bytes must be positive")
    norm_sha = expected_sha256.strip().lower()
    if not _HEX64_RE.fullmatch(norm_sha):
        raise GovernanceError("INVALID_ARTIFACT_IDENTITY", "--expected-sha256 must be a 64-hex SHA-256 digest")
    norm_md5: str | None = None
    if expected_md5 is not None:
        norm_md5 = expected_md5.strip().lower()
        if not _HEX32_RE.fullmatch(norm_md5):
            raise GovernanceError("INVALID_ARTIFACT_IDENTITY", "--expected-md5 must be a 32-hex MD5 digest")
    if not origin_task_id.strip() or not origin_session_id.strip():
        raise GovernanceError("INVALID_PROVENANCE", "--origin-task-id and --origin-session-id are required")
    norm_client = origin_client_id.strip().lower()
    if norm_client in rw.FORBIDDEN_CLIENTS:
        raise GovernanceError("CLIENT_FORBIDDEN", f"cannot adopt artifacts from forbidden client {origin_client_id!r}")
    if norm_client not in rw.ALLOWED_CLIENTS:
        raise GovernanceError(
            "INVALID_PROVENANCE",
            f"unsupported origin_client_id {origin_client_id!r}; expected one of {sorted(rw.ALLOWED_CLIENTS)}",
        )

    grant_dict, resolved_gid, norm_dest, live_warn = _resolve_drive_authorization(
        config,
        mode="legacy-recovery",
        drive_grant_id=drive_grant_id,
        drive_grant_prefix=drive_grant_prefix,
        drive_folder_id=drive_folder_id,
        destination=destination,
        verify_live=False,
    )
    assert norm_dest is not None
    _norm_d, remote, sub_rel, target_fid = _validate_gov_destination(norm_dest, grant_dict)

    expanded_src = Path(os.path.expanduser(str(source_file)))
    extra_forbidden = (config.governance_root, config.storage.state_root)
    raw, meta = _safe_read_and_hash_single_file(
        expanded_src,
        max_file_bytes=int(grant_dict["max_file_bytes"]),
        extra_forbidden_roots=extra_forbidden,
        scan_content=bool(grant_dict.get("require_secret_scan", True)),
        forbid_git_markers=True,
    )

    if meta["bytes"] != expected_bytes:
        raise GovernanceError(
            "ARTIFACT_IDENTITY_MISMATCH",
            f"source byte size mismatch: expected={expected_bytes}, actual={meta['bytes']}",
        )
    if meta["sha256"] != norm_sha:
        raise GovernanceError(
            "ARTIFACT_IDENTITY_MISMATCH",
            f"source SHA-256 mismatch: expected={norm_sha}, actual={meta['sha256']}",
        )
    if norm_md5 is not None and meta["md5"] != norm_md5:
        raise GovernanceError(
            "ARTIFACT_IDENTITY_MISMATCH",
            f"source MD5 mismatch: expected={norm_md5}, actual={meta['md5']}",
        )

    did = _validate_gov_id(
        delivery_id or f"adopt-{secrets.token_hex(6)}",
        field_name="delivery_id",
        code="INVALID_DELIVERY_ID",
    )
    ddir, mpath, apath, _lpath, pdir = _delivery_paths(config.governance_root, did)
    key = _ensure_gov_key(config.governance_root)
    reg_lock = config.governance_root / "deliveries" / "registry.lock"
    with rw._file_lock(reg_lock):
        if ddir.exists() or ddir.is_symlink():
            raise GovernanceError("DELIVERY_ALREADY_EXISTS", f"delivery_id {did!r} already exists")
        _ensure_gov_private_dir(ddir, create=True)

    try:
        sealed_files = _write_sealed_payload(pdir, [(raw, meta)])
        now = rw._now_iso()
        record: dict[str, Any] = {
            "schema_version": GOVERNANCE_SCHEMA_VERSION,
            "contract": ARTIFACT_DELIVERY_CONTRACT,
            "record_version": 0,
            "delivery_id": did,
            "kind": "legacy-adoption",
            "status": "ADOPTED_READY",
            "owner_uid": os.getuid(),
            "created_at": now,
            "updated_at": now,
            "adopted_by": caller,
            "task_id": None,
            "session_id": origin_session_id.strip(),
            "client_id": norm_client,
            "source_mode": "legacy-recovery",
            "allowed_source_root": str(Path(meta["source_path"]).parent),
            "source_spec": meta["relative_path"],
            "provenance": {
                "origin_task_id": origin_task_id.strip(),
                "origin_session_id": origin_session_id.strip(),
                "origin_client_id": norm_client,
                "origin_mode": origin_mode.strip(),
                "origin_source": origin_source.strip(),
                "original_file_preserved": True,
            },
            "drive_grant_id": resolved_gid,
            "drive_grant": grant_dict,
            "correlation_refs": _build_correlation_refs(
                source_mode="legacy-recovery",
                drive_grant_id=resolved_gid,
                drive_grant_sha256=rw.compute_grant_sha256(grant_dict),
                target_folder_id=target_fid,
            ),
            "destination": norm_dest,
            "remote": remote,
            "sub_rel": sub_rel,
            "target_folder_id": target_fid,
            "files": sealed_files,
            "attempt_count": 0,
            "active_operation": None,
            "receipts": [],
            "final_receipt": None,
            "note": note,
        }
        _sign_and_write_delivery(mpath, record, key)
        _append_gov_audit(
            apath,
            key,
            {
                "at": now,
                "event": "delivery_adopt",
                "delivery_id": did,
                "origin_task_id": origin_task_id.strip(),
                "origin_session_id": origin_session_id.strip(),
                "source_path": meta["source_path"],
                "bytes": meta["bytes"],
                "sha256": meta["sha256"],
                "md5": meta["md5"],
                "destination": norm_dest,
                "target_folder_id": target_fid,
            },
        )
    except Exception:
        rw._unseal_and_remove_tree(ddir)
        raise

    return {
        "ok": True,
        "command": "deliver.adopt",
        "delivery": record,
        "live_warning": live_warn,
    }


def _reconcile_verified_remote_entries(
    expected_files: list[dict[str, Any]],
    remote_entries: dict[str, dict[str, Any]],
    *,
    readback_error: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    verified: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    for item in expected_files:
        rel = str(item["relative_path"])
        rem = remote_entries.get(rel)
        if rem is None:
            unverified.append({**item, "verify_error": readback_error or "missing_on_remote"})
            continue
        if rem.get("_duplicate_remote_path") is True:
            unverified.append({**item, "verify_error": "duplicate_remote_path_ambiguous"})
            continue
        rem_size = rem.get("Size")
        hashes = rem.get("Hashes") or {}
        rem_md5 = str(hashes.get("md5") or hashes.get("MD5") or "").strip().lower()
        if rem_size != int(item["bytes"]):
            unverified.append(
                {**item, "verify_error": f"size_mismatch (remote={rem_size}, local={item['bytes']})"}
            )
        elif not rem_md5 or rem_md5 != str(item["md5"]):
            unverified.append(
                {**item, "verify_error": f"md5_mismatch (remote={rem_md5!r}, local={item['md5']!r})"}
            )
        else:
            rem_id = rem.get("ID")
            verified.append(
                {
                    **item,
                    "remote_id": rem_id,
                    "remote_md5": rem_md5,
                    "drive_url": f"https://drive.google.com/file/d/{rem_id}/view" if rem_id else None,
                }
            )
    return verified, unverified


def execute_delivery(
    config: GovernanceConfig,
    *,
    delivery_id: str,
    dry_run: bool = False,
    allow_missing_source: bool = False,
) -> dict[str, Any]:
    """Execute host-trusted Drive delivery (dry-run or real) with remote MD5 readback & idempotent recovery."""
    return _execute_delivery(
        config,
        caller=_ensure_trusted_host_caller(config),
        delivery_id=delivery_id,
        dry_run=dry_run,
        allow_missing_source=allow_missing_source,
    )


def _execute_request_bound_delivery(config: GovernanceConfig, *, delivery_id: str, dry_run: bool) -> dict[str, Any]:
    """Inline execution for ``deliver request/recover --execute`` after the caller was bound to its grant."""
    return _execute_delivery(
        config,
        caller=_ensure_trusted_host_caller(config, agent_request_bound=True),
        delivery_id=delivery_id,
        dry_run=dry_run,
        allow_missing_source=False,
    )


def _execute_delivery(
    config: GovernanceConfig,
    *,
    caller: dict[str, Any],
    delivery_id: str,
    dry_run: bool,
    allow_missing_source: bool,
) -> dict[str, Any]:
    did = _validate_gov_id(delivery_id, field_name="delivery_id", code="INVALID_DELIVERY_ID")
    _ddir, _mp, _ap, lock_path, pdir = _delivery_paths(config.governance_root, did)
    receipt_id = f"rcpt-{secrets.token_hex(6)}"

    # Phase 1: lock, verify HMAC + audit chain + sealed payload + unchanged source, claim active_operation.
    with rw._file_lock(lock_path):
        record, key, mpath, apath, _lp, _pdir = load_and_verify_delivery(config, did)
        _verify_gov_audit(apath, key)

        active_op = record.get("active_operation")
        if active_op is not None:
            if rw.is_process_identity_alive(active_op.get("owner_process")):
                raise GovernanceError(
                    "DELIVERY_ACTIVE_CONFLICT",
                    f"delivery {did!r} is currently in flight by PID {active_op['owner_process'].get('pid')}",
                    recovery_state="IN_FLIGHT",
                )
            raise GovernanceError(
                "DELIVERY_RECOVERY_REQUIRED",
                f"delivery {did!r} has an unsettled interrupted operation; run `agent-session deliver recover --delivery-id {did}` first",
                recovery_state="RECOVERY_REQUIRED",
                next_steps=[f"agent-session deliver recover --delivery-id {did}"],
            )

        if record.get("kind") == "external-remote-reconciliation":
            raise GovernanceError(
                "READONLY_RECONCILIATION_NOT_EXECUTABLE",
                f"delivery {did!r} is a read-only external reconciliation record and cannot be uploaded/executed",
            )

        # Already verified delivered -> idempotent success without re-uploading!
        if record["status"] == "VERIFIED_DELIVERED" and not dry_run and record.get("final_receipt"):
            return {
                "ok": True,
                "command": "deliver.execute",
                "delivery_id": did,
                "status": "VERIFIED_DELIVERED",
                "idempotent_replay": True,
                "receipt": record["final_receipt"],
            }

        # Verify grant is still ACTIVE and matches delivery manifest fields when backed by grant registry.
        if record.get("drive_grant_id"):
            grant_rec = load_and_verify_drive_grant(config, str(record["drive_grant_id"]), require_active=True, access="write")
            gbody = grant_rec["grant"]
            recorded_gsha = record.get("drive_grant_sha256")
            if (
                gbody.get("remote") != record.get("remote")
                or gbody.get("allowed_prefix") != (record.get("drive_grant") or {}).get("allowed_prefix")
                or gbody.get("target_folder_id") != record.get("target_folder_id")
                or record.get("source_mode") not in set(gbody.get("allowed_modes") or [])
                or (recorded_gsha is not None and grant_rec.get("grant_sha256") != recorded_gsha)
            ):
                raise GovernanceError(
                    "GRANT_INTEGRITY_VIOLATION",
                    f"delivery {did!r} disagrees with active Drive grant {record['drive_grant_id']!r}",
                )
            rec_cb = record.get("caller_binding") if isinstance(record.get("caller_binding"), dict) else {}
            rec_outbox_raw = rec_cb.get("bound_outbox_dir")
            rec_outbox = Path(str(rec_outbox_raw)).resolve(strict=False) if rec_outbox_raw else None
            _enforce_drive_grant_constraints(
                config,
                grant_id=str(record["drive_grant_id"]),
                grant_dict=gbody,
                principal_type=str(rec_cb.get("principal_type") or ""),
                client_id=str(record.get("client_id") or ""),
                source_mode=str(record.get("source_mode") or ""),
                admitted_task_id=record.get("task_id"),
                task_key=rec_cb.get("task_key"),
                source_files=list(record["files"]),
                task_outbox_root=rec_outbox,
                exclude_delivery_id=did,
            )
        else:
            _assert_no_revoked_drive_grant_for_target(
                config,
                remote=str(record["remote"]),
                target_folder_id=str(record["target_folder_id"]),
            )

        sealed_items = _verify_sealed_payload(pdir, list(record["files"]))
        _verify_original_sources_unchanged(list(record["files"]), allow_missing_source=allow_missing_source)

        remote = str(record["remote"])
        sub_rel = str(record["sub_rel"])
        target_fid = str(record["target_folder_id"])
        norm_dest = str(record["destination"])
        allowed_prefix = str(record["drive_grant"]["allowed_prefix"])
        expected_files = list(record["files"])
        prior_attempts = int(record.get("attempt_count", 0))
        linked_task_id = record.get("task_id")

        now = rw._now_iso()
        record["active_operation"] = {
            "receipt_id": receipt_id,
            "phase": "PRECHECK",
            "dry_run": bool(dry_run),
            "started_at": now,
            "owner_process": caller,
        }
        record["updated_at"] = now
        _sign_and_write_delivery(mpath, record, key)
        _append_gov_audit(
            apath,
            key,
            {
                "at": now,
                "event": "delivery_execute_claim",
                "delivery_id": did,
                "receipt_id": receipt_id,
                "dry_run": bool(dry_run),
                "prior_attempts": prior_attempts,
            },
        )

    def _assert_active_op_owner(cur: dict[str, Any]) -> None:
        if (cur.get("active_operation") or {}).get("receipt_id") != receipt_id:
            raise GovernanceError(
                "DELIVERY_CONFLICT",
                f"active_operation ownership lost for delivery {did!r} (expected {receipt_id!r})",
            )

    def _clear_active_on_error(exc: GovernanceError, *, audit_event: str = "delivery_refused") -> None:
        with rw._file_lock(lock_path):
            cur, key_l, mp_l, ap_l, _lp, _pd = load_and_verify_delivery(config, did)
            if (cur.get("active_operation") or {}).get("receipt_id") == receipt_id:
                cur["active_operation"] = None
                cur["updated_at"] = rw._now_iso()
                _sign_and_write_delivery(mp_l, cur, key_l)
            _append_gov_audit(
                ap_l,
                key_l,
                {
                    "at": rw._now_iso(),
                    "event": audit_event,
                    "delivery_id": did,
                    "receipt_id": receipt_id,
                    "code": exc.code,
                    "reason": exc.reason,
                },
            )

    staging_root = Path(tempfile.mkdtemp(prefix="at-deliver-stage-"))
    os.chmod(staging_root, 0o700)
    try:
        items_to_stage = list(sealed_items)
        try:
            # 1. Re-verify live Drive folder ID (blocks folder rename/swap/protected target).
            try:
                live_fid = rw._resolve_drive_folder_id(remote, allowed_prefix, config.storage)
            except rw.WorkspaceError as exc:
                raise GovernanceError(
                    exc.code,
                    exc.reason,
                    recovery_state="RETRYABLE_REMOTE_ERROR",
                    next_steps=[f"agent-session deliver execute --delivery-id {did}"],
                ) from exc
            if live_fid != target_fid:
                raise GovernanceError(
                    "DRIVE_FOLDER_ID_MISMATCH",
                    f"live Drive folder ID changed ({live_fid!r} != {target_fid!r})",
                    recovery_state="GRANT_TARGET_DRIFT",
                )

            # 2. Check existing remote files (with hash!) for duplicate paths, overwrite refusal,
            #    or idempotent lost-receipt / multi-file partial retry recovery.
            remote_target = f"{remote}{sub_rel}"
            try:
                existing_remote = rw._list_remote_files(
                    remote_target,
                    target_fid,
                    config.storage,
                    with_hash=True,
                    allow_missing_dir=True,
                )
            except rw.WorkspaceError as exc:
                raise GovernanceError(
                    exc.code,
                    exc.reason,
                    recovery_state="RETRYABLE_REMOTE_ERROR",
                    next_steps=[f"agent-session deliver execute --delivery-id {did}"],
                ) from exc

            dup_remote = [
                str(item["relative_path"])
                for item in expected_files
                if (existing_remote.get(str(item["relative_path"])) or {}).get("_duplicate_remote_path") is True
            ]
            if dup_remote:
                raise GovernanceError(
                    "DRIVE_REMOTE_AMBIGUOUS",
                    f"duplicate remote Drive objects exist for {', '.join(sorted(dup_remote)[:10])}; manual inspection required",
                    recovery_state="REMOTE_AMBIGUOUS_MANUAL_CHECK",
                )

            existing_conflicts = [
                item for item in expected_files if item["relative_path"] in existing_remote
            ]
            if existing_conflicts:
                # Idempotent lost-receipt or partial-upload retry is ONLY allowed when this exact
                # delivery was previously attempted (prior_attempts >= 1) AND every existing remote
                # object in our manifest matches exact Size + MD5!
                if not dry_run and prior_attempts >= 1:
                    ver_existing, unver_existing = _reconcile_verified_remote_entries(
                        existing_conflicts, existing_remote
                    )
                    if not unver_existing and len(ver_existing) == len(existing_conflicts):
                        if len(ver_existing) == len(expected_files):
                            finished_at = rw._now_iso()
                            receipt = {
                                "receipt_id": receipt_id,
                                "at": finished_at,
                                "status": "VERIFIED_DELIVERED",
                                "dry_run": False,
                                "recovered_idempotently": True,
                                "destination": norm_dest,
                                "target_folder_id": target_fid,
                                "files": expected_files,
                                "verified_files": ver_existing,
                                "unverified_files": [],
                                "rclone_stderr_summary": "reconciled existing remote object matching exact size and MD5 after interrupted receipt",
                            }
                            with rw._file_lock(lock_path):
                                cur, key_l, mp_l, ap_l, _lp, _pd = load_and_verify_delivery(config, did)
                                _assert_active_op_owner(cur)
                                cur["active_operation"] = None
                                cur["status"] = "VERIFIED_DELIVERED"
                                cur["receipts"].append(receipt)
                                cur["final_receipt"] = receipt
                                cur["updated_at"] = finished_at
                                _sign_and_write_delivery(mp_l, cur, key_l)
                                _append_gov_audit(
                                    ap_l,
                                    key_l,
                                    {
                                        "at": finished_at,
                                        "event": "delivery_idempotent_reconciled",
                                        "delivery_id": did,
                                        "receipt_id": receipt_id,
                                        "destination": norm_dest,
                                        "target_folder_id": target_fid,
                                        "verified_count": len(ver_existing),
                                    },
                                )
                            warnings: list[str] = []
                            if linked_task_id:
                                w = _mark_task_delivery_completed(config, str(linked_task_id), did)
                                if w:
                                    warnings.append(w)
                            out_reconciled: dict[str, Any] = {
                                "ok": True,
                                "command": "deliver.execute",
                                "delivery_id": did,
                                "status": "VERIFIED_DELIVERED",
                                "recovered_idempotently": True,
                                "receipt": receipt,
                            }
                            if warnings:
                                out_reconciled["warnings"] = warnings
                            return out_reconciled
                        # Partial multi-file upload resume: skip already-verified remote files and upload only missing ones!
                        verified_rels = {str(it["relative_path"]) for it in ver_existing}
                        items_to_stage = [
                            (raw_b, it) for raw_b, it in sealed_items if str(it["relative_path"]) not in verified_rels
                        ]
                    else:
                        conflict_names = sorted(str(it["relative_path"]) for it in existing_conflicts)
                        raise GovernanceError(
                            "DRIVE_OVERWRITE_REFUSED",
                            f"refusing unauthorized overwrite of mismatched remote files: {', '.join(conflict_names[:10])}",
                            recovery_state="REMOTE_CONFLICT_PRESERVED",
                            next_steps=[
                                "Inspect the existing remote file; use a new versioned filename or destination subpath."
                            ],
                        )
                else:
                    conflict_names = sorted(str(it["relative_path"]) for it in existing_conflicts)
                    raise GovernanceError(
                        "DRIVE_OVERWRITE_REFUSED",
                        f"refusing unauthorized overwrite of existing remote files: {', '.join(conflict_names[:10])}",
                        recovery_state="REMOTE_CONFLICT_PRESERVED",
                        next_steps=[
                            "Inspect the existing remote file; use a new versioned filename or destination subpath."
                        ],
                    )

            # 3. Write already-verified in-memory bytes into private staging directory for rclone (no second unverified read).
            for verified_raw, item in items_to_stage:
                out_path = staging_root / item["relative_path"]
                out_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                out_path.write_bytes(verified_raw)
                os.chmod(out_path, 0o600)
        except GovernanceError as exc:
            _clear_active_on_error(exc)
            raise

        # 4. For real upload, persist attempt_count++ & phase=UPLOADING BEFORE calling rclone!
        if not dry_run:
            with rw._file_lock(lock_path):
                cur, key_l, mp_l, _ap_l, _lp, _pd = load_and_verify_delivery(config, did)
                _assert_active_op_owner(cur)
                cur["attempt_count"] = int(cur.get("attempt_count", 0)) + 1
                cur["status"] = "UPLOADING"
                cur["active_operation"]["phase"] = "UPLOADING"
                cur["updated_at"] = rw._now_iso()
                _sign_and_write_delivery(mp_l, cur, key_l)

        rclone_args = [
            "copy",
            "--drive-root-folder-id",
            target_fid,
            "--ignore-existing",
            "--copy-links=false",
            "--timeout",
            "120s",
            "--contimeout",
            "30s",
            "--retries",
            "1",
            "--low-level-retries",
            "1",
            "--transfers",
            "2",
            "--drive-upload-cutoff",
            "256k",
            "--drive-chunk-size",
            "1M",
        ]
        if dry_run:
            rclone_args.append("--dry-run")
        rclone_args.extend([str(staging_root), remote_target])

        try:
            copy_rc, copy_out, copy_err = rw._run_rclone(rclone_args, config.storage)
        except rw.WorkspaceError as exc:
            if dry_run:
                gov_exc = GovernanceError(exc.code, exc.reason, recovery_state="DRY_RUN_FAILED")
                _clear_active_on_error(gov_exc)
                raise gov_exc from exc
            failed_at = rw._now_iso()
            fail_receipt = {
                "receipt_id": receipt_id,
                "at": failed_at,
                "status": "PARTIAL_FAILED",
                "dry_run": False,
                "recovered_idempotently": False,
                "copy_returncode": -1,
                "destination": norm_dest,
                "target_folder_id": target_fid,
                "files": expected_files,
                "verified_files": [],
                "unverified_files": expected_files,
                "rclone_stderr_summary": exc.reason[:400],
            }
            with rw._file_lock(lock_path):
                cur, key_l, mp_l, ap_l, _lp, _pd = load_and_verify_delivery(config, did)
                _assert_active_op_owner(cur)
                cur["active_operation"] = None
                cur["status"] = "PARTIAL_FAILED"
                cur["receipts"].append(fail_receipt)
                cur["updated_at"] = failed_at
                _sign_and_write_delivery(mp_l, cur, key_l)
                _append_gov_audit(
                    ap_l,
                    key_l,
                    {
                        "at": failed_at,
                        "event": "delivery_failed",
                        "delivery_id": did,
                        "receipt_id": receipt_id,
                        "status": "PARTIAL_FAILED",
                        "code": exc.code,
                        "reason": exc.reason[:240],
                    },
                )
            raise GovernanceError(
                exc.code,
                exc.reason,
                recovery_state="PARTIAL_FAILED",
                next_steps=[f"agent-session deliver execute --delivery-id {did}"],
                extra={"receipt": fail_receipt},
            ) from exc

        summary_text = (copy_err or copy_out).strip()[:400]

        if dry_run:
            if copy_rc != 0:
                exc = GovernanceError(
                    "RCLONE_DELIVERY_FAILED",
                    f"rclone copy --dry-run failed (rc={copy_rc}): {summary_text}",
                    recovery_state="DRY_RUN_FAILED",
                )
                _clear_active_on_error(exc)
                raise exc
            finished_at = rw._now_iso()
            receipt = {
                "receipt_id": receipt_id,
                "at": finished_at,
                "status": "DRY_RUN",
                "dry_run": True,
                "destination": norm_dest,
                "target_folder_id": target_fid,
                "files": expected_files,
                "rclone_stderr_summary": summary_text,
            }
            with rw._file_lock(lock_path):
                cur, key_l, mp_l, ap_l, _lp, _pd = load_and_verify_delivery(config, did)
                _assert_active_op_owner(cur)
                cur["active_operation"] = None
                cur["receipts"].append(receipt)
                # DRY_RUN never marks VERIFIED_DELIVERED!
                cur["updated_at"] = finished_at
                _sign_and_write_delivery(mp_l, cur, key_l)
                _append_gov_audit(
                    ap_l,
                    key_l,
                    {
                        "at": finished_at,
                        "event": "delivery_dry_run",
                        "delivery_id": did,
                        "receipt_id": receipt_id,
                        "destination": norm_dest,
                        "target_folder_id": target_fid,
                        "file_count": len(expected_files),
                    },
                )
            return {
                "ok": True,
                "command": "deliver.execute",
                "delivery_id": did,
                "status": cur["status"],
                "dry_run": True,
                "receipt": receipt,
            }

        # 5. Mandatory post-upload remote Size + MD5 readback verification across ALL expected_files.
        readback_error: str | None = None
        remote_after: dict[str, dict[str, Any]] = {}
        try:
            remote_after = rw._list_remote_files(
                remote_target,
                target_fid,
                config.storage,
                with_hash=True,
                allow_missing_dir=True,
            )
        except rw.WorkspaceError as exc:
            readback_error = exc.reason

        verified_files, unverified_files = _reconcile_verified_remote_entries(
            expected_files, remote_after, readback_error=readback_error
        )
        fully_verified = (
            copy_rc == 0
            and readback_error is None
            and len(verified_files) == len(expected_files)
            and not unverified_files
        )
        finished_at = rw._now_iso()
        status_str = (
            "VERIFIED_DELIVERED"
            if fully_verified
            else ("PARTIAL_FAILED" if copy_rc != 0 else "VERIFICATION_FAILED")
        )
        receipt = {
            "receipt_id": receipt_id,
            "at": finished_at,
            "status": status_str,
            "dry_run": False,
            "recovered_idempotently": False,
            "copy_returncode": copy_rc,
            "destination": norm_dest,
            "target_folder_id": target_fid,
            "files": expected_files,
            "verified_files": verified_files,
            "unverified_files": unverified_files,
            "rclone_stderr_summary": summary_text,
        }
        with rw._file_lock(lock_path):
            cur, key_l, mp_l, ap_l, _lp, _pd = load_and_verify_delivery(config, did)
            _assert_active_op_owner(cur)
            cur["active_operation"] = None
            cur["status"] = status_str
            cur["receipts"].append(receipt)
            if fully_verified:
                cur["final_receipt"] = receipt
            cur["updated_at"] = finished_at
            _sign_and_write_delivery(mp_l, cur, key_l)
            _append_gov_audit(
                ap_l,
                key_l,
                {
                    "at": finished_at,
                    "event": "delivery_verified" if fully_verified else "delivery_failed",
                    "delivery_id": did,
                    "receipt_id": receipt_id,
                    "status": status_str,
                    "destination": norm_dest,
                    "target_folder_id": target_fid,
                    "verified_count": len(verified_files),
                    "unverified_count": len(unverified_files),
                },
            )

        if not fully_verified:
            err_code = "RCLONE_DELIVERY_FAILED" if copy_rc != 0 else "DRIVE_DELIVERY_VERIFICATION_FAILED"
            raise GovernanceError(
                err_code,
                f"delivery not verified (status={status_str}, verified={len(verified_files)}/{len(expected_files)}, rc={copy_rc})",
                recovery_state=status_str,
                next_steps=[
                    f"agent-session deliver inspect --delivery-id {did}",
                    f"agent-session deliver execute --delivery-id {did}",
                ],
                extra={"receipt": receipt},
            )

        warnings_final: list[str] = []
        if linked_task_id:
            w = _mark_task_delivery_completed(config, str(linked_task_id), did)
            if w:
                warnings_final.append(w)

        out_final: dict[str, Any] = {
            "ok": True,
            "command": "deliver.execute",
            "delivery_id": did,
            "status": "VERIFIED_DELIVERED",
            "recovered_idempotently": False,
            "receipt": receipt,
        }
        if warnings_final:
            out_final["warnings"] = warnings_final
        return out_final
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)


def _mark_task_delivery_completed(config: GovernanceConfig, task_id: str, delivery_id: str) -> str | None:
    def _mutate(rec: dict[str, Any]) -> None:
        ad = rec.setdefault("artifact_delivery", {})
        ad["pending_obligation"] = False
        ad["completed_delivery_id"] = delivery_id
        ad["readiness"] = "COMPLETED"
        if delivery_id not in ad.setdefault("delivery_ids", []):
            ad["delivery_ids"].append(delivery_id)
        if rec.get("state") == "ADMITTED":
            rec["state"] = "DELIVERED"

    try:
        _update_task_record(
            config,
            task_id,
            _mutate,
            audit_event="task_delivery_completed",
            audit_extra={"delivery_id": delivery_id},
        )
    except GovernanceError as exc:
        return f"delivery verified on Drive, but linked task {task_id!r} update failed ({exc.code}): {exc.reason}"
    return None


def _has_control_or_shell_meta(text: str) -> bool:
    if _CONTROLLED_FORBIDDEN_SHELL_CHARS.search(text):
        return True
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def _validate_utf8_subpath(raw: str | None) -> str:
    if not raw:
        return ""
    if not isinstance(raw, str):
        raise GovernanceError("DELIVER_INVALID_DESTINATION", "subpath must be a string")
    if _has_control_or_shell_meta(raw):
        raise GovernanceError("DELIVER_INVALID_DESTINATION", f"subpath contains forbidden characters: {raw!r}")
    cleaned = raw.strip().strip("/")
    if not cleaned:
        return ""
    parts = [p for p in cleaned.split("/") if p]
    if not parts or len(cleaned.encode("utf-8")) > 256:
        raise GovernanceError("DELIVER_INVALID_DESTINATION", f"invalid subpath: {raw!r}")
    for seg in parts:
        if seg in {".", "..", ".git"} or seg.startswith("-"):
            raise GovernanceError("DELIVER_INVALID_DESTINATION", f"forbidden subpath segment: {seg!r}")
        if seg in rw.HARD_DENIED_DRIVE_TOKENS:
            raise GovernanceError("DRIVE_DESTINATION_FORBIDDEN", f"subpath touches hard-denied Drive token: {seg!r}")
    return "/".join(parts)


def _validate_utf8_target_name(raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise GovernanceError("DELIVER_INVALID_DESTINATION", "target_name must be a non-empty UTF-8 filename")
    name = raw.strip()
    if "/" in name or "\\" in name or _has_control_or_shell_meta(name):
        raise GovernanceError("DELIVER_INVALID_DESTINATION", f"target_name contains forbidden characters: {raw!r}")
    if name in {".", "..", ".git"} or name.startswith("-") or len(name.encode("utf-8")) > 255:
        raise GovernanceError("DELIVER_INVALID_DESTINATION", f"invalid target_name: {raw!r}")
    if name in rw.HARD_DENIED_DRIVE_TOKENS:
        raise GovernanceError("DRIVE_DESTINATION_FORBIDDEN", f"target_name matches hard-denied Drive token: {name!r}")
    return name


def _is_inside_canonical_checkout(path: Path, config: GovernanceConfig) -> bool:
    """Return True if ``path`` lies inside a protected canonical checkout."""
    probe = path if path.is_dir() else path.parent
    try:
        dec = _run_wc_describe(probe, config)
    except (GovernanceError, rw.WorkspaceError, OSError):
        return False
    code = str(dec.get("code") or "")
    if code == "OUTSIDE_CONTROLLER_GOVERNANCE":
        return False
    role = str(dec.get("role") or "")
    repo_p = dec.get("repository_path")
    wt_p = dec.get("worktree_path")
    same_as_canonical = bool(repo_p and wt_p and str(repo_p) == str(wt_p))
    return bool(
        role in {"canonical", "control-plane"}
        or dec.get("canonical_protected") is True
        or code == "BLOCK_CANONICAL"
        or same_as_canonical
    )


def _match_lineage_holder(
    holder: dict[str, Any] | None,
    lineage: list[dict[str, Any]],
) -> bool:
    """Return True iff ``holder`` (pid, boot_id, start_ticks) matches a live process in ``lineage``."""
    if not isinstance(holder, dict):
        return False
    h_pid = holder.get("pid")
    h_boot = holder.get("boot_id")
    h_ticks = holder.get("start_ticks")
    if type(h_pid) is not int or h_pid < 1 or not isinstance(h_boot, str) or type(h_ticks) is not int:
        return False
    for anc in lineage:
        if (
            anc.get("pid") == h_pid
            and anc.get("boot_id") == h_boot
            and anc.get("start_ticks") == h_ticks
            and anc.get("state") != "Z"
        ):
            return True
    return False


_GENERIC_NON_PROVIDER_EXES = frozenset(
    {
        "bash",
        "sh",
        "dash",
        "zsh",
        "fish",
        "csh",
        "tcsh",
        "ksh",
        "python",
        "python3",
        "systemd",
        "init",
        "tmux",
        "screen",
        "sshd",
        "login",
        "su",
        "sudo",
        "env",
        "timeout",
        "nohup",
        "bwrap",
        "agent-session",
        "xargs",
        "make",
        "perl",
        "ruby",
        "awk",
        "sed",
    }
)


def _provider_exe_realpath(anc: dict[str, Any]) -> str:
    """Recover the installed path only for a kernel-confirmed unlinked executable."""
    observed = str(anc.get("exe_realpath") or "")
    suffix = " (deleted)"
    if not observed.endswith(suffix):
        return observed
    original = Path(observed.removesuffix(suffix))
    user_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if not (
        original.is_relative_to("/usr")
        or original.parent in (
            user_home / "bin",
            user_home / ".local/bin",
            user_home / ".local/share/claude/versions",
        )
    ):
        return observed
    pid = anc.get("pid")
    if type(pid) is not int or pid < 1:
        return observed
    # Check the same inode for both facts. A literal filename can end in the same suffix.
    try:
        fd = os.open(f"/proc/{pid}/exe", os.O_PATH | os.O_CLOEXEC)
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        return observed
    try:
        if os.fstat(fd).st_nlink == 0 and os.readlink(f"/proc/self/fd/{fd}") == observed:
            return str(original)
    finally:
        os.close(fd)
    return observed


def _classify_verified_provider_process(anc: dict[str, Any], exe: str) -> str | None:
    """Classify a single live `/proc` lineage entry as a verified Provider process (never generic shell/init)."""
    if anc.get("state") == "Z":
        return None
    if not exe:
        return None
    exe_path = Path(exe.strip())
    exe_base = exe_path.name.lower()
    exe_parts = tuple(p.lower() for p in exe_path.parts)
    cmdline = tuple(str(tok) for tok in (anc.get("cmdline") or ()))

    # Forbidden client check first (direct binary or Node entrypoint).
    for fc in rw.FORBIDDEN_CLIENTS:
        if exe_base == fc or exe_base.startswith(f"{fc}-"):
            raise GovernanceError(
                "CLIENT_FORBIDDEN",
                f"forbidden client {fc!r} detected in caller process lineage",
            )
    if exe_base in {"node", "nodejs"} and len(cmdline) >= 2 and not cmdline[1].startswith("-"):
        script_base = Path(cmdline[1]).name.lower()
        for fc in rw.FORBIDDEN_CLIENTS:
            if script_base in {fc, f"{fc}.js"} or f"/{fc}/" in cmdline[1].lower():
                raise GovernanceError(
                    "CLIENT_FORBIDDEN",
                    f"forbidden client {fc!r} detected in caller process lineage",
                )

    # Never match generic shells, interpreters, supervisors, or wrappers.
    if exe_base in _GENERIC_NON_PROVIDER_EXES or exe_base.startswith("python"):
        return None

    # Direct verified Provider binaries (including versioned native binaries).
    if exe_base in rw.ALLOWED_CLIENTS:
        return exe_base
    if exe_base in {"antigravity", "antigravity-cli"} or exe_base.startswith("agy-"):
        return "agy"
    if exe_base.startswith("claude-") or (
        "claude" in exe_parts
        and "versions" in exe_parts
        and len(cmdline) >= 1
        and Path(cmdline[0]).name.lower() in {"claude", exe_base}
    ):
        return "claude"
    if exe_base.startswith("codex-"):
        return "codex"
    if exe_base.startswith("grok-"):
        return "grok"

    # Verified Node.js Provider runtime entrypoints (e.g. `@openai/codex/bin/codex.js`).
    if exe_base in {"node", "nodejs"} and len(cmdline) >= 2 and not cmdline[1].startswith("-"):
        script_lower = cmdline[1].lower()
        script_base = Path(cmdline[1]).name.lower()
        if script_base in {"codex", "codex.js"} or "/@openai/codex/" in script_lower:
            return "codex"
        if script_base in {"claude", "claude.js"} or "/@anthropic-ai/claude-code/" in script_lower:
            return "claude"
        if script_base in {"agy", "agy.js"}:
            return "agy"
        if script_base in {"grok", "grok.js"}:
            return "grok"

    return None


def _detect_provider_ancestor_from_lineage(lineage: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the innermost verified live Provider ancestor from kernel `/proc` lineage, or None."""
    for anc in lineage:
        exe_real = _provider_exe_realpath(anc)
        if exe_real.endswith(" (deleted)") and _classify_verified_provider_process(
            anc, exe_real.removesuffix(" (deleted)")
        ) is not None:
            # An ambiguous provider is neither an authenticated agent nor a host terminal.
            raise GovernanceError("UNTRUSTED_CALLER_CONTEXT", "cannot verify the unlinked provider executable")
        provider = _classify_verified_provider_process(anc, exe_real)
        if provider is None:
            continue
        pid = anc.get("pid")
        boot_id = anc.get("boot_id")
        start_ticks = anc.get("start_ticks")
        if (
            type(pid) is int
            and pid >= 1
            and isinstance(boot_id, str)
            and boot_id
            and type(start_ticks) is int
            and exe_real
        ):
            return {
                "provider": provider,
                "pid": pid,
                "boot_id": boot_id,
                "start_ticks": start_ticks,
                "exe_realpath": exe_real,
            }
    return None


def _detect_client_from_lineage(lineage: list[dict[str, Any]]) -> str | None:
    """Inspect kernel /proc ancestor executables for a known or forbidden client binary."""
    prov = _detect_provider_ancestor_from_lineage(lineage)
    return str(prov["provider"]) if prov is not None else None


def _provider_ancestor_key(pa: dict[str, Any] | None) -> tuple[str, int, str, int, str] | None:
    if not isinstance(pa, dict):
        return None
    provider = str(pa.get("provider") or "").strip().lower()
    pid = pa.get("pid")
    boot_id = pa.get("boot_id")
    start_ticks = pa.get("start_ticks")
    exe_real = str(pa.get("exe_realpath") or "")
    if (
        provider in rw.ALLOWED_CLIENTS
        and type(pid) is int
        and pid >= 1
        and isinstance(boot_id, str)
        and boot_id
        and type(start_ticks) is int
        and exe_real
    ):
        return (provider, pid, boot_id, start_ticks, exe_real)
    return None


def _resolve_delivery_principal(
    config: GovernanceConfig,
    *,
    cwd: Path | None = None,
    host_admin: bool = False,
    allow_research: bool = False,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Unified principal resolver for scoped agent operations. Fetch also admits signed research sessions:

      - ``strict_crs``: kernel ``/proc`` signed ``canonical-readonly`` session bound to
        ``(session_id, task_id, outbox_dir, client_id)``.
      - ``managed_worktree_agent``: Controller ``writer-session host-check`` + ``describe`` +
        ``/proc`` lineage authentication bound to real ``(allocation_id, task_key, authority_key,
        owner, client_id, lease_id, linked_worktree_root)`` (never ``"unknown"``).
      - ``bare_client_session``: un-admitted local session limited to non-task deliveries it
        created itself (or via the same live verified Provider ancestor) or allowed controlled
        source roots (never cross-task or cross-session).
      - ``host_admin``: explicit host-trusted admin path (forbidden inside guarded sessions).
    """
    try:
        active = rw.find_matching_ancestor_session(config.storage, start_pid=config.start_pid)
    except rw.WorkspaceError as exc:
        raise GovernanceError(
            "UNTRUSTED_CALLER_CONTEXT",
            f"caller session lineage check failed ({exc.code}): {exc.reason}",
        ) from exc

    # Existing signed workspace records identify their mode by workspace_id.
    active_mode = None
    if active is not None:
        active_mode = active.get("session_mode") or ("research-workspace" if active.get("workspace_id") else None)
    if active is not None and active_mode != "canonical-readonly" and not (allow_research and active_mode == "research-workspace"):
        raise GovernanceError(
            "UNTRUSTED_CALLER_CONTEXT",
            f"controlled delivery operation is forbidden inside isolated Research Workspace session "
            f"{active.get('session_id')!r}; use Research Workspace/Job delivery contract instead",
        )
    if active is None and os.environ.get("RESEARCH_WORKSPACE_ID"):
        raise GovernanceError(
            "UNTRUSTED_CALLER_CONTEXT",
            "controlled delivery operation refused when RESEARCH_WORKSPACE_ID is present",
        )

    lineage = rw.collect_ancestor_lineage(config.start_pid)
    provider_ancestor = _detect_provider_ancestor_from_lineage(lineage)
    lineage_client = str(provider_ancestor["provider"]) if provider_ancestor is not None else None
    ident = rw.current_process_identity()
    try:
        exe_real = os.path.realpath(f"/proc/{ident['pid']}/exe")
    except OSError:
        exe_real = ""
    eff_cwd = (cwd or Path.cwd()).resolve(strict=False)
    lineage_ids = [
        {
            "pid": anc["pid"],
            "boot_id": anc["boot_id"],
            "start_ticks": anc["start_ticks"],
            "exe_realpath": _provider_exe_realpath(anc),
        }
        for anc in lineage
    ]

    if active is not None:
        if host_admin:
            raise GovernanceError(
                "UNTRUSTED_CALLER_CONTEXT",
                "host-admin delivery operation is forbidden inside active strict canonical-readonly session",
            )
        raw_cid = str(active.get("client_id") or "agy").strip().lower()
        if not raw_cid or raw_cid in rw.FORBIDDEN_CLIENTS or raw_cid not in rw.ALLOWED_CLIENTS:
            raise GovernanceError(
                "CLIENT_FORBIDDEN",
                f"unknown or forbidden client_id {raw_cid!r} in canonical-readonly session",
            )
        canonical = active_mode == "canonical-readonly"
        binding = {
            **ident,
            "uid": os.getuid(),
            "exe_realpath": exe_real,
            "cwd": str(eff_cwd),
            "principal_type": "strict_crs" if canonical else "research_session",
            "detected_mode": active_mode,
            "strict_crs": canonical,
            "client_id": raw_cid,
            "provider_ancestor": provider_ancestor,
            "ancestor_session_id": active.get("session_id"),
            "admitted_task_id": active.get("task_id"),
            "bound_outbox_dir": active.get("outbox_dir"),
            "linked_worktree_root": None,
            "allocation_id": None,
            "task_key": None,
            "authority_key": None,
            "owner": None,
            "lease_id": None,
            "lineage_identities": lineage_ids,
        }
        return binding, active

    if host_admin:
        binding = {
            **ident,
            "uid": os.getuid(),
            "exe_realpath": exe_real,
            "cwd": str(eff_cwd),
            "principal_type": "host_admin",
            "detected_mode": "canonical-readonly",
            "strict_crs": False,
            "client_id": "host-admin",
            "provider_ancestor": provider_ancestor,
            "ancestor_session_id": None,
            "admitted_task_id": None,
            "bound_outbox_dir": None,
            "linked_worktree_root": None,
            "allocation_id": None,
            "task_key": None,
            "authority_key": None,
            "owner": None,
            "lease_id": None,
            "lineage_identities": lineage_ids,
        }
        return binding, None

    # Probe Controller for managed-worktree agent identity (`describe` + `host-check` + `/proc` lineage).
    try:
        dec = _run_wc_describe(eff_cwd, config)
    except (GovernanceError, rw.WorkspaceError, OSError):
        dec = {}

    code = str(dec.get("code") or "")
    role = str(dec.get("role") or "")
    repo_p = dec.get("repository_path")
    wt_p = dec.get("worktree_path")
    same_as_canonical = bool(repo_p and wt_p and str(repo_p) == str(wt_p))
    is_canonical = bool(
        role in {"canonical", "control-plane"}
        or dec.get("canonical_protected") is True
        or code == "BLOCK_CANONICAL"
        or same_as_canonical
    )
    is_linked_wt = bool(
        code == "WRITER_SESSION_DESCRIBED"
        and not is_canonical
        and isinstance(wt_p, str)
        and wt_p
    )

    # AT-B: If Controller explicitly reports a managed linked-worktree auth/lease/lifecycle error
    # (not OUTSIDE_CONTROLLER_GOVERNANCE and not a protected canonical checkout), fail closed immediately!
    if (
        not is_linked_wt
        and not is_canonical
        and code not in {"", "OUTSIDE_CONTROLLER_GOVERNANCE"}
        and (
            bool(dec.get("allocation_id"))
            or (isinstance(wt_p, str) and bool(wt_p))
            or str(dec.get("admission") or "").upper() in {"REFUSED", "DENIED"}
            or any(
                tok in code.upper()
                for tok in ("LEASE", "REFUSED", "DENIED", "LIFECYCLE", "ALLOCATION", "HOST_CHECK", "WRITER_SESSION")
            )
        )
    ):
        raise GovernanceError(
            "UNTRUSTED_CALLER_CONTEXT",
            f"managed linked-worktree describe rejected caller (code={code!r}); refusing downgrade to bare_client_session",
        )

    if is_linked_wt:
        hc = _run_wc_host_check(eff_cwd, config)
        lease = dec.get("lease") if isinstance(dec.get("lease"), dict) else {}
        desc_holder = lease.get("holder") if isinstance(lease.get("holder"), dict) else None

        hc_ok = False
        hc_explicit_deny = False
        hc_holder: dict[str, Any] | None = None
        if isinstance(hc, dict):
            hc_decision = hc.get("decision") if isinstance(hc.get("decision"), dict) else hc
            hc_ok = bool(
                hc_decision.get("ok") is True
                or hc_decision.get("authenticated") is True
                or str(hc_decision.get("code") or "") in {"HOST_CHECK_OK", "WRITER_SESSION_AUTHENTICATED"}
            )
            hc_explicit_deny = not hc_ok and bool(
                hc_decision.get("ok") is False
                or hc_decision.get("authenticated") is False
                or str(hc_decision.get("admission") or "").upper() in {"REFUSED", "DENIED"}
                or int(hc.get("_returncode", 0)) != 0
            )
            cand_h = hc_decision.get("holder")
            if isinstance(cand_h, dict):
                hc_holder = cand_h
            elif isinstance(hc_decision.get("lease"), dict) and isinstance(hc_decision["lease"].get("holder"), dict):
                hc_holder = hc_decision["lease"]["holder"]

        if hc_explicit_deny:
            raise GovernanceError(
                "UNTRUSTED_CALLER_CONTEXT",
                f"managed-worktree writer-session host-check explicitly denied caller in {wt_p!r}; "
                "refusing downgrade to bare_client_session",
            )

        dec_lifecycle = str(dec.get("lifecycle") or "ACTIVE").upper()
        if dec_lifecycle != "ACTIVE":
            raise GovernanceError(
                "UNTRUSTED_CALLER_CONTEXT",
                f"managed-worktree {wt_p!r} lifecycle is {dec_lifecycle!r} (expected ACTIVE); "
                "refusing downgrade to bare_client_session",
            )

        lease_status = str(lease.get("status") or "ACTIVE").upper()
        if lease_status != "ACTIVE":
            raise GovernanceError(
                "UNTRUSTED_CALLER_CONTEXT",
                f"managed-worktree {wt_p!r} writer lease status is {lease_status!r} (expected ACTIVE); "
                "refusing downgrade to bare_client_session",
            )

        lineage_matched = _match_lineage_holder(hc_holder or desc_holder, lineage)
        if not (hc_ok or (hc is None and lineage_matched)):
            raise GovernanceError(
                "UNTRUSTED_CALLER_CONTEXT",
                f"managed-worktree authentication failed for {wt_p!r} (host-check not authenticated and "
                "caller lineage does not match active lease holder); refusing downgrade to bare_client_session",
            )

        eff_holder = hc_holder or desc_holder or {}
        hc_client = str(eff_holder.get("client_id") or "").strip().lower()
        if not hc_client or hc_client in rw.FORBIDDEN_CLIENTS or hc_client not in rw.ALLOWED_CLIENTS:
            raise GovernanceError(
                "UNTRUSTED_CALLER_CONTEXT",
                f"managed-worktree holder has unknown or forbidden provider/client_id: {hc_client!r}",
            )
        alloc_id = str(
            dec.get("allocation_id")
            or (hc.get("allocation_id") if isinstance(hc, dict) else "")
            or ""
        ).strip()
        if not alloc_id:
            raise GovernanceError(
                "UNTRUSTED_CALLER_CONTEXT",
                "managed-worktree authentication missing Controller allocation_id",
            )
        binding = {
            **ident,
            "uid": os.getuid(),
            "exe_realpath": exe_real,
            "cwd": str(eff_cwd),
            "principal_type": "managed_worktree_agent",
            "detected_mode": "managed-worktree",
            "strict_crs": False,
            "client_id": hc_client,
            "provider_ancestor": provider_ancestor,
            "ancestor_session_id": eff_holder.get("session_id"),
            "admitted_task_id": None,
            "bound_outbox_dir": None,
            "linked_worktree_root": str(Path(wt_p).resolve(strict=False)),
            "allocation_id": alloc_id,
            "task_key": dec.get("task_key") or (hc.get("task_key") if isinstance(hc, dict) else None),
            "authority_key": dec.get("authority_key") or (hc.get("authority_key") if isinstance(hc, dict) else None),
            "owner": dec.get("owner") or (hc.get("owner") if isinstance(hc, dict) else None),
            "lease_id": lease.get("lease_id") or (hc.get("lease_id") if isinstance(hc, dict) else None),
            "lineage_identities": lineage_ids,
        }
        return binding, None

    # Un-admitted bare client session (never writes "unknown" and cannot claim arbitrary task_id/delivery_id).
    binding = {
        **ident,
        "uid": os.getuid(),
        "exe_realpath": exe_real,
        "cwd": str(eff_cwd),
        "principal_type": "bare_client_session",
        "detected_mode": "canonical-readonly",
        "strict_crs": False,
        "client_id": lineage_client or "host-bare-session",
        "provider_ancestor": provider_ancestor,
        "ancestor_session_id": None,
        "admitted_task_id": None,
        "bound_outbox_dir": None,
        "linked_worktree_root": None,
        "allocation_id": None,
        "task_key": None,
        "authority_key": None,
        "owner": None,
        "lease_id": None,
        "lineage_identities": lineage_ids,
    }
    return binding, None


def _principal_matches_creator_process(record: dict[str, Any], principal: dict[str, Any]) -> bool:
    """Check whether ``principal`` shares live verified Provider ancestor or exact creator process identity."""
    lineage = principal.get("lineage_identities") or []
    caller_keys = {
        (int(item["pid"]), str(item["boot_id"]), int(item["start_ticks"]))
        for item in lineage
        if isinstance(item, dict)
        and type(item.get("pid")) is int
        and isinstance(item.get("boot_id"), str)
        and type(item.get("start_ticks")) is int
    }
    caller_keys.add((int(principal["pid"]), str(principal["boot_id"]), int(principal["start_ticks"])))

    caller_pa_key = _provider_ancestor_key(principal.get("provider_ancestor"))
    caller_lineage_with_exe = {
        (int(item["pid"]), str(item["boot_id"]), int(item["start_ticks"]), str(item.get("exe_realpath") or ""))
        for item in lineage
        if isinstance(item, dict)
        and type(item.get("pid")) is int
        and isinstance(item.get("boot_id"), str)
        and type(item.get("start_ticks")) is int
        and isinstance(item.get("exe_realpath"), str)
        and item.get("exe_realpath")
    }

    for field_name in ("caller_binding", "adopted_by", "submitted_by"):
        creator = record.get(field_name)
        if not isinstance(creator, dict):
            continue
        # 1. Cross-CLI stable verified Provider ancestor match (AT-A).
        creator_pa_key = _provider_ancestor_key(creator.get("provider_ancestor"))
        if creator_pa_key is not None:
            if caller_pa_key is not None and caller_pa_key == creator_pa_key:
                return True
            _c_prov, c_pa_pid, c_pa_boot, c_pa_ticks, c_pa_exe = creator_pa_key
            if (c_pa_pid, c_pa_boot, c_pa_ticks, c_pa_exe) in caller_lineage_with_exe:
                return True
        # 2. Exact creator process identity match (for same-process or no-provider host scripts;
        # never matches shared generic shell/systemd/init ancestors).
        c_pid = creator.get("pid")
        c_boot = creator.get("boot_id")
        c_ticks = creator.get("start_ticks")
        if (
            type(c_pid) is int
            and isinstance(c_boot, str)
            and type(c_ticks) is int
            and (c_pid, c_boot, c_ticks) in caller_keys
        ):
            return True
    return False


def _principal_has_signed_continuation_access(
    config: GovernanceConfig | None,
    record: dict[str, Any],
    principal: dict[str, Any],
) -> bool:
    """Check host-signed task continuation records (`task-admission/v1` + `task-continuation-brief/v1`) for lawful continuity."""
    if config is None:
        return False
    ptype = str(principal.get("principal_type") or "")
    candidate_tasks: list[dict[str, Any]] = []
    if ptype == "strict_crs":
        bound_tid = principal.get("admitted_task_id")
        if bound_tid:
            with suppress(GovernanceError):
                candidate_tasks.append(load_and_verify_task(config, str(bound_tid)))
    elif ptype == "managed_worktree_agent":
        alloc_id = str(principal.get("allocation_id") or "")
        wt_root = str(principal.get("linked_worktree_root") or "")
        if alloc_id or wt_root:
            tdir = _tasks_dir(config.governance_root)
            if tdir.exists():
                for entry in sorted(tdir.iterdir()):
                    if not entry.name.endswith(".json") or entry.name.endswith(".continuation.json") or entry.name.startswith("."):
                        continue
                    tid = entry.name.removesuffix(".json")
                    with suppress(GovernanceError):
                        trec = load_and_verify_task(config, tid)
                        t_wt = str((trec.get("repository_scope") or {}).get("worktree_path") or "")
                        t_alloc = str(((trec.get("recovery") or {}).get("continuation_context") or {}).get("controller_allocation_id") or "")
                        if (alloc_id and t_alloc == alloc_id) or (wt_root and t_wt == wt_root):
                            candidate_tasks.append(trec)
    else:
        return False

    rec_did = str(record.get("delivery_id") or "")
    rec_tid = record.get("task_id")
    rec_cb = record.get("caller_binding") if isinstance(record.get("caller_binding"), dict) else {}
    rec_pa_key = _provider_ancestor_key(rec_cb.get("provider_ancestor"))

    for trec in candidate_tasks:
        cont = (trec.get("recovery") or {}).get("continuation_context")
        if not isinstance(cont, dict):
            continue
        cont_dids = cont.get("continued_from_delivery_ids")
        if rec_did and isinstance(cont_dids, list) and rec_did in {str(x) for x in cont_dids}:
            return True
        from_tid = cont.get("from_task_id")
        if rec_tid is not None and from_tid and str(rec_tid) == str(from_tid):
            return True
        cont_pa_key = _provider_ancestor_key(cont.get("continued_from_provider_ancestor"))
        if (
            cont_pa_key is not None
            and rec_pa_key is not None
            and cont_pa_key == rec_pa_key
            and rec_cb.get("principal_type") == "bare_client_session"
        ):
            return True
    return False


def _delivery_belongs_to_principal(
    record: dict[str, Any],
    principal: dict[str, Any],
    *,
    config: GovernanceConfig | None = None,
) -> bool:
    """Return True iff ``principal`` is authorized to inspect/list/recover ``record``."""
    ptype = str(principal.get("principal_type") or "")
    if ptype == "host_admin":
        return True

    rec_cb = record.get("caller_binding") if isinstance(record.get("caller_binding"), dict) else {}
    rec_tid = record.get("task_id")

    if ptype == "strict_crs":
        bound_tid = principal.get("admitted_task_id")
        bound_sid = principal.get("ancestor_session_id")
        if rec_tid is not None:
            if bound_tid and str(rec_tid) == str(bound_tid):
                return True
            return _principal_has_signed_continuation_access(config, record, principal)
        if bound_sid and (
            str(record.get("session_id") or "") == str(bound_sid)
            or str(rec_cb.get("ancestor_session_id") or "") == str(bound_sid)
        ):
            return True
        return _principal_has_signed_continuation_access(config, record, principal)

    if ptype == "managed_worktree_agent":
        alloc_id = str(principal.get("allocation_id") or "")
        wt_root = str(principal.get("linked_worktree_root") or "")
        rec_alloc = str(rec_cb.get("allocation_id") or "")
        if rec_alloc:
            if alloc_id and rec_alloc == alloc_id:
                return True
            return _principal_has_signed_continuation_access(config, record, principal)
        corr_wc = (record.get("correlation_refs") or {}).get("wc_ref")
        if isinstance(corr_wc, dict) and corr_wc.get("allocation_id"):
            if alloc_id and str(corr_wc["allocation_id"]) == alloc_id:
                return True
            return _principal_has_signed_continuation_access(config, record, principal)
        if (
            wt_root
            and record.get("source_mode") == "managed-worktree"
            and str(record.get("allowed_source_root") or "") == wt_root
        ):
            return True
        return _principal_has_signed_continuation_access(config, record, principal)

    if ptype == "bare_client_session":
        # Bare sessions may NEVER access task-bound or strict_crs/managed-worktree deliveries!
        if rec_tid is not None:
            return False
        if rec_cb.get("strict_crs") is True or rec_cb.get("principal_type") in {
            "strict_crs",
            "managed_worktree_agent",
        }:
            return False
        return _principal_matches_creator_process(record, principal)

    return False


def _delivery_next_steps(
    delivery_id: str,
    *,
    status: str,
    principal_type: str,
    grant_status: str = "ACTIVE",
    active_dead: bool = False,
) -> list[str]:
    """Generate mode-aware, actually-reachable next_steps commands (never suggest execute to strict_crs)."""
    if status == "VERIFIED_DELIVERED":
        return []
    if grant_status != "ACTIVE":
        return [
            f"Drive grant status is {grant_status}; ask host admin to inspect or register an ACTIVE drive-grant/v1."
        ]
    if principal_type == "strict_crs":
        if active_dead:
            return [
                f"agent-session deliver recover --delivery-id {delivery_id} --json",
                f"agent-session deliver status --delivery-id {delivery_id} --json",
            ]
        return [
            f"agent-session deliver status --delivery-id {delivery_id} --json",
            "agent-session deliver list --json",
        ]
    if principal_type == "host_admin":
        if active_dead:
            return [f"agent-session deliver recover --delivery-id {delivery_id} --execute --json"]
        return [
            f"agent-session deliver execute --delivery-id {delivery_id}",
            f"agent-session deliver status --delivery-id {delivery_id} --json",
        ]
    # managed_worktree_agent / bare_client_session
    if active_dead:
        return [f"agent-session deliver recover --delivery-id {delivery_id} --execute --json"]
    return [
        f"agent-session deliver recover --delivery-id {delivery_id} --execute --json",
        f"agent-session deliver status --delivery-id {delivery_id} --json",
    ]


def _allowed_source_roots_for_controlled_request(
    config: GovernanceConfig,
    *,
    caller_binding: dict[str, Any],
    task_id: str | None,
) -> tuple[list[Path], str | None]:
    """Return strictly allowed source root directories and resolved admitted task_id (if any)."""
    ptype = str(caller_binding.get("principal_type") or "")
    admitted_tid = caller_binding.get("admitted_task_id")

    if ptype == "strict_crs" or caller_binding.get("strict_crs"):
        if task_id and (not admitted_tid or str(task_id) != str(admitted_tid)):
            raise GovernanceError(
                "CALLER_TASK_SCOPE_DENIED",
                f"canonical-readonly session is bound to task {admitted_tid!r}, not {task_id!r}",
            )
        outbox_raw = caller_binding.get("bound_outbox_dir")
        if not isinstance(outbox_raw, str) or not outbox_raw:
            raise GovernanceError(
                "DELIVER_SOURCE_OUTSIDE_SCOPE",
                "canonical-readonly session has no admitted outbox_dir bound for delivery",
            )
        if admitted_tid:
            trec = load_and_verify_task(config, str(admitted_tid))
            resolved_task = _resolve_admitted_task_source_roots(config, trec, allow_research_workspace=False)
            task_outbox = resolved_task["outbox_root"]
            if task_outbox is None:
                raise GovernanceError(
                    "OUTBOX_NOT_ADMITTED",
                    f"admitted task {admitted_tid!r} has no authorized outbox directory",
                )
            if str(Path(outbox_raw).resolve(strict=False)) != str(task_outbox.resolve(strict=False)):
                raise GovernanceError(
                    "DELIVER_SOURCE_OUTSIDE_SCOPE",
                    f"session outbox_dir {outbox_raw!r} disagrees with admitted task outbox {str(task_outbox)!r}",
                )
            return [task_outbox], str(admitted_tid)
        resolved_outbox = _validate_allowed_source_root(outbox_raw, invalid_code="OUTBOX_UNSAFE")
        return [resolved_outbox], None

    if task_id:
        if ptype == "bare_client_session":
            raise GovernanceError(
                "CALLER_TASK_SCOPE_DENIED",
                f"un-admitted bare session cannot claim admitted task {task_id!r}; "
                "task_id is an identifier, not an authorization credential",
            )
        trec = load_and_verify_task(config, task_id)
        resolved_task = _resolve_admitted_task_source_roots(config, trec, allow_research_workspace=False)
        if ptype == "managed_worktree_agent":
            wt_root = caller_binding.get("linked_worktree_root")
            task_wt = resolved_task["worktree_root"]
            if (
                resolved_task["task_mode"] != "managed-worktree"
                or task_wt is None
                or not wt_root
                or str(task_wt.resolve(strict=False)) != str(Path(str(wt_root)).resolve(strict=False))
            ):
                raise GovernanceError(
                    "CALLER_TASK_SCOPE_DENIED",
                    f"managed-worktree principal ({wt_root!r}) is not authorized for task {task_id!r}",
                )
        roots = list(resolved_task["roots"])
        if not roots:
            raise GovernanceError(
                "DELIVER_SOURCE_OUTSIDE_SCOPE",
                f"admitted task {task_id!r} has no authorized deliverable source root",
            )
        return roots, task_id

    configured = (
        tuple(p.expanduser().resolve(strict=False) for p in config.controlled_source_roots)
        if config.controlled_source_roots is not None
        else default_controlled_source_roots()
    )
    roots = list(configured)
    if caller_binding.get("linked_worktree_root"):
        roots.append(Path(str(caller_binding["linked_worktree_root"])).resolve(strict=False))
    return roots, None


def _ensure_path_within_roots(path: Path, roots: list[Path], *, code: str, label: str) -> Path:
    for root in roots:
        rr = root.resolve(strict=False)
        if path != rr and path.is_relative_to(rr):
            return rr
    raise GovernanceError(
        code,
        f"{label} {str(path)!r} is outside allowed deliverable source roots: {[str(r) for r in roots]}",
    )


def _read_controlled_request_file(
    request_file: Path,
    *,
    allowed_roots: list[Path],
    config: GovernanceConfig,
) -> dict[str, Any]:
    raw_str = str(request_file)
    if _has_control_or_shell_meta(raw_str):
        raise GovernanceError("INVALID_REQUEST_FILE", f"request file path contains forbidden characters: {raw_str!r}")
    expanded = Path(os.path.expanduser(raw_str))
    if expanded.suffix != ".json":
        raise GovernanceError("INVALID_REQUEST_FILE", f"request file must end with .json: {raw_str!r}")
    extra_forbidden = (config.governance_root, config.storage.state_root)
    raw, meta = _safe_read_and_hash_single_file(
        expanded,
        max_file_bytes=256 * 1024,
        extra_forbidden_roots=extra_forbidden,
        scan_content=False,
        forbid_git_markers=True,
    )
    src_path = Path(meta["source_path"])
    if _is_inside_canonical_checkout(src_path, config):
        raise GovernanceError("CANONICAL_SOURCE_FORBIDDEN", f"request file inside canonical checkout refused: {src_path}")
    _ensure_path_within_roots(src_path, allowed_roots, code="INVALID_REQUEST_FILE", label="request file")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GovernanceError("INVALID_REQUEST_FILE", f"request file is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise GovernanceError("INVALID_REQUEST_FILE", "request file payload must be a JSON object")
    allowed_keys = {
        "source",
        "source_file",
        "drive_grant_id",
        "subpath",
        "target_name",
        "task_id",
        "idempotency_key",
        "note",
    }
    unknown = sorted(set(parsed) - allowed_keys)
    if unknown:
        raise GovernanceError("INVALID_REQUEST_FILE", f"unsupported keys in request file: {', '.join(unknown)}")
    return parsed


def _list_all_deliveries_unchecked(config: GovernanceConfig) -> list[dict[str, Any]]:
    """Internal helper enumerating all HMAC-verified delivery records without principal filtering."""
    ddir = _deliveries_dir(config.governance_root)
    if not ddir.exists():
        return []
    out: list[dict[str, Any]] = []
    for entry in sorted(ddir.iterdir()):
        if not entry.is_dir() or entry.is_symlink():
            continue
        if not (entry / "manifest.json").exists():
            continue
        rec, _k, _mp, _ap, _lp, _pd = load_and_verify_delivery(config, entry.name)
        out.append(rec)
    return out


def _delivery_dispatch_trigger_path(gov_root: Path) -> Path:
    """Host-dispatch wakeup trigger file under ``governance/v1/deliveries/.dispatch-trigger`` (never an authorization)."""
    return _deliveries_dir(gov_root) / ".dispatch-trigger"


def request_delivery_host_dispatch(
    config: GovernanceConfig,
    delivery_id: str,
    *,
    host_admin: bool = False,
) -> dict[str, Any]:
    """Queue an HMAC-signed controlled delivery for host-trusted dispatch and touch the wakeup trigger."""
    principal, _active = _resolve_delivery_principal(config, host_admin=host_admin)
    did = _validate_gov_id(delivery_id, field_name="delivery_id", code="INVALID_DELIVERY_ID")
    _ddir, _mp, _ap, lock_path, _pdir = _delivery_paths(config.governance_root, did)
    reg_lock = _deliveries_dir(config.governance_root) / "registry.lock"
    now = rw._now_iso()

    with rw._file_lock(reg_lock), rw._file_lock(lock_path):
        record, key, mpath, apath, _lp, _pd = load_and_verify_delivery(config, did)
        if not _delivery_belongs_to_principal(record, principal, config=config):
            raise GovernanceError(
                "CALLER_TASK_SCOPE_DENIED",
                f"delivery {did!r} does not belong to the current caller principal",
            )
        if record.get("kind") != "controlled-request":
            raise GovernanceError(
                "DELIVER_DISPATCH_UNSUPPORTED",
                f"only controlled-request deliveries support host dispatch (got {record.get('kind')!r})",
            )
        if record.get("status") == "VERIFIED_DELIVERED":
            return {
                "ok": True,
                "command": "deliver.dispatch_request",
                "delivery_id": did,
                "already_delivered": True,
                "status": "VERIFIED_DELIVERED",
                "delivery": record,
            }
        # Re-verify grant is still ACTIVE & digest-pinned before queueing wakeup.
        gid = str(record.get("drive_grant_id") or "")
        if not gid:
            raise GovernanceError("DRIVE_GRANT_REQUIRED", f"delivery {did!r} missing drive_grant_id")
        grec = load_and_verify_drive_grant(config, gid, require_active=True, access="write")
        if record.get("drive_grant_sha256") and grec.get("grant_sha256") != record.get("drive_grant_sha256"):
            raise GovernanceError("GRANT_INTEGRITY_VIOLATION", f"drive-grant/v1 {gid!r} digest drifted")

        cur_hd = record.get("host_dispatch") if isinstance(record.get("host_dispatch"), dict) else {}
        if cur_hd.get("state") == "CLAIMED" and rw.is_process_identity_alive(cur_hd.get("claim_owner_process")):
            return {
                "ok": True,
                "command": "deliver.dispatch_request",
                "delivery_id": did,
                "already_claimed_live": True,
                "status": record["status"],
                "delivery": record,
            }

        record["host_dispatch"] = {
            "state": "PENDING",
            "requested": True,
            "requested_at": now,
            "requested_by_principal": principal["principal_type"],
            "requested_by_session": principal.get("ancestor_session_id"),
            "claim_owner_process": None,
            "claimed_at": None,
            "completed_at": None,
            "last_error": None,
        }
        record["updated_at"] = now
        _sign_and_write_delivery(mpath, record, key)
        _append_gov_audit(
            apath,
            key,
            {
                "at": now,
                "event": "delivery_host_dispatch_requested",
                "delivery_id": did,
                "principal_type": principal["principal_type"],
                "session_id": principal.get("ancestor_session_id"),
            },
        )
        rw._atomic_write_json(
            _delivery_dispatch_trigger_path(config.governance_root),
            {"delivery_id": did, "at": now, "nonce": secrets.token_hex(6)},
        )

    return {
        "ok": True,
        "command": "deliver.dispatch_request",
        "delivery_id": did,
        "queued": True,
        "status": record["status"],
        "delivery": record,
    }


def dispatch_pending_deliveries(
    config: GovernanceConfig,
    *,
    max_deliveries: int = 8,
    delivery_id: str | None = None,
) -> dict[str, Any]:
    """Host-trusted worker advancing pending/crashed controlled deliveries with crash-safe one-by-one claim.

    Never batch-clears ``requested`` before execution: each delivery is atomically claimed with
    ``host_dispatch.state = "CLAIMED"`` + kernel ``/proc`` ``claim_owner_process`` and immediately
    executed; if a prior dispatcher crashed mid-claim, liveness checks detect the dead PID and
    safely take over recovery while still refusing live concurrent dispatchers.
    """
    caller = _ensure_trusted_host_caller(config)
    ddir = _deliveries_dir(config.governance_root)
    if not ddir.exists():
        return {
            "ok": True,
            "command": "deliver.dispatch_pending",
            "dispatched_count": 0,
            "failed_count": 0,
            "skipped_live_count": 0,
            "dispatched": [],
            "failed": [],
            "skipped_live": [],
        }

    limit = max(1, min(64, int(max_deliveries)))
    entries = (
        [_delivery_paths(config.governance_root, delivery_id)[0]]
        if delivery_id is not None
        else sorted(ddir.iterdir())
    )

    dispatched: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    skipped_live: list[str] = []
    processed = 0

    for child in entries:
        if processed >= limit:
            break
        if not child.is_dir() or child.is_symlink() or not (child / "manifest.json").is_file():
            continue
        did = child.name
        _d, _mp, _ap, lock_path, pdir = _delivery_paths(config.governance_root, did)

        claimed = False
        reclaimed_from_crash = False
        with rw._file_lock(lock_path):
            try:
                rec, key, mpath, apath, _lp, _pd = load_and_verify_delivery(config, did)
            except GovernanceError:
                continue
            if rec.get("kind") != "controlled-request":
                continue
            if rec.get("status") == "VERIFIED_DELIVERED":
                continue

            hd = rec.get("host_dispatch") if isinstance(rec.get("host_dispatch"), dict) else None
            if hd is None:
                continue
            hd_state = str(hd.get("state") or "")
            is_pending = hd_state == "PENDING" or (hd.get("requested") is True and hd_state not in {"CLAIMED", "COMPLETED", "FAILED"})
            is_claimed = hd_state == "CLAIMED"

            if not is_pending and not is_claimed:
                continue

            if is_claimed:
                if rw.is_process_identity_alive(hd.get("claim_owner_process")):
                    skipped_live.append(did)
                    continue
                reclaimed_from_crash = True

            # Check active_operation liveness; refuse if live, recover stale dead op before re-claiming.
            active_op = rec.get("active_operation")
            if isinstance(active_op, dict):
                if rw.is_process_identity_alive(active_op.get("owner_process")):
                    skipped_live.append(did)
                    continue
                rec["active_operation"] = None
                rec["status"] = "PARTIAL_INTERRUPTED"
                rec["receipts"].append(
                    {
                        "receipt_id": active_op.get("receipt_id", f"rcpt-{secrets.token_hex(6)}"),
                        "at": rw._now_iso(),
                        "status": "PARTIAL_INTERRUPTED",
                        "dry_run": bool(active_op.get("dry_run", False)),
                        "note": "dispatcher detected dead active_operation owner; recovering before retry",
                    }
                )
                reclaimed_from_crash = True

            now = rw._now_iso()
            new_hd = dict(hd)
            new_hd["state"] = "CLAIMED"
            new_hd["requested"] = True
            new_hd["claimed_at"] = now
            new_hd["claim_owner_process"] = caller
            new_hd["reclaimed_from_crash"] = reclaimed_from_crash
            rec["host_dispatch"] = new_hd
            rec["updated_at"] = now
            _sign_and_write_delivery(mpath, rec, key)
            _append_gov_audit(
                apath,
                key,
                {
                    "at": now,
                    "event": "delivery_host_dispatch_reclaimed" if reclaimed_from_crash else "delivery_host_dispatch_claimed",
                    "delivery_id": did,
                    "dispatcher_pid": caller["pid"],
                },
            )
            claimed = True

        if not claimed:
            continue
        processed += 1

        try:
            # Live re-verification BEFORE executing: grant ACTIVE + digest, sealed 0400 payload, and record integrity.
            rec_live, _k_live, _mp_live, _ap_live, _lp_live, _pd_live = load_and_verify_delivery(config, did)
            gid = str(rec_live.get("drive_grant_id") or "")
            if not gid:
                raise GovernanceError("DRIVE_GRANT_REQUIRED", f"delivery {did!r} missing drive_grant_id")
            grec = load_and_verify_drive_grant(config, gid, require_active=True, access="write")
            if rec_live.get("drive_grant_sha256") and grec.get("grant_sha256") != rec_live.get("drive_grant_sha256"):
                raise GovernanceError(
                    "GRANT_INTEGRITY_VIOLATION",
                    f"drive-grant/v1 {gid!r} digest drifted since request creation",
                )
            _verify_sealed_payload(pdir, list(rec_live["files"]))

            if int(rec_live.get("attempt_count", 0)) == 0:
                execute_delivery(config, delivery_id=did, dry_run=True)
            exec_res = execute_delivery(config, delivery_id=did, dry_run=False)

            with rw._file_lock(lock_path):
                fin_rec, fin_key, fin_mp, fin_ap, _flp, _fpd = load_and_verify_delivery(config, did)
                fin_hd = dict(fin_rec.get("host_dispatch") or {})
                fin_hd["state"] = "COMPLETED"
                fin_hd["requested"] = False
                fin_hd["claim_owner_process"] = None
                fin_hd["completed_at"] = rw._now_iso()
                fin_hd["last_error"] = None
                fin_rec["host_dispatch"] = fin_hd
                fin_rec["updated_at"] = rw._now_iso()
                _sign_and_write_delivery(fin_mp, fin_rec, fin_key)
                _append_gov_audit(
                    fin_ap,
                    fin_key,
                    {
                        "at": rw._now_iso(),
                        "event": "delivery_host_dispatch_completed",
                        "delivery_id": did,
                        "status": exec_res["status"],
                    },
                )
            dispatched.append(
                {
                    "delivery_id": did,
                    "status": exec_res["status"],
                    "reclaimed_from_crash": reclaimed_from_crash,
                    "recovered_idempotently": bool(exec_res.get("recovered_idempotently")),
                }
            )
        except (GovernanceError, rw.WorkspaceError) as exc:
            with rw._file_lock(lock_path), suppress(GovernanceError):
                err_rec, err_key, err_mp, err_ap, _elp, _epd = load_and_verify_delivery(config, did)
                err_hd = dict(err_rec.get("host_dispatch") or {})
                err_hd["state"] = "FAILED"
                err_hd["requested"] = False
                err_hd["claim_owner_process"] = None
                err_hd["last_error"] = {"code": exc.code, "reason": exc.reason}
                err_rec["host_dispatch"] = err_hd
                err_rec["updated_at"] = rw._now_iso()
                _sign_and_write_delivery(err_mp, err_rec, err_key)
                _append_gov_audit(
                    err_ap,
                    err_key,
                    {
                        "at": rw._now_iso(),
                        "event": "delivery_host_dispatch_failed",
                        "delivery_id": did,
                        "code": exc.code,
                        "reason": exc.reason[:240],
                    },
                )
            failed.append({"delivery_id": did, "code": exc.code, "reason": exc.reason})

    return {
        "ok": True,
        "command": "deliver.dispatch_pending",
        "dispatched_count": len(dispatched),
        "failed_count": len(failed),
        "skipped_live_count": len(skipped_live),
        "dispatched": dispatched,
        "failed": failed,
        "skipped_live": skipped_live,
    }


def request_controlled_delivery(
    config: GovernanceConfig,
    *,
    source: str | None = None,
    request_file: Path | None = None,
    drive_grant_id: str | None = None,
    subpath: str = "",
    target_name: str | None = None,
    task_id: str | None = None,
    idempotency_key: str | None = None,
    dry_run: bool = False,
    execute: bool = False,
    wait: bool = False,
    host_admin: bool = False,
    note: str = "",
    delivery_id: str | None = None,
) -> dict[str, Any]:
    """Submit (and optionally execute or host-dispatch) a controlled artifact delivery using drive-grant/v1."""
    if (source is not None) == (request_file is not None):
        raise GovernanceError(
            "DELIVER_INVALID_REQUEST",
            "provide exactly one of --source (or --source-file) or --request-file",
        )

    caller_binding, _active_session = _resolve_delivery_principal(config, host_admin=host_admin)
    principal_type = str(caller_binding["principal_type"])
    initial_roots, resolved_tid = _allowed_source_roots_for_controlled_request(
        config, caller_binding=caller_binding, task_id=task_id
    )

    eff_source = source
    eff_gid = drive_grant_id
    eff_subpath = subpath
    eff_target_name = target_name
    eff_task_id = task_id
    eff_idem = idempotency_key
    eff_note = note
    if request_file is not None:
        rf_data = _read_controlled_request_file(request_file, allowed_roots=initial_roots, config=config)
        rf_src = rf_data.get("source") if rf_data.get("source") is not None else rf_data.get("source_file")
        if not isinstance(rf_src, str) or not rf_src.strip():
            raise GovernanceError("INVALID_REQUEST_FILE", "request file must specify a non-empty 'source'")
        eff_source = rf_src.strip()
        if eff_gid is None and rf_data.get("drive_grant_id") is not None:
            eff_gid = str(rf_data["drive_grant_id"]).strip()
        elif eff_gid is not None and rf_data.get("drive_grant_id") is not None and str(rf_data["drive_grant_id"]).strip() != eff_gid:
            raise GovernanceError("DELIVER_INVALID_REQUEST", "--drive-grant-id disagrees with request file")
        if not eff_subpath and rf_data.get("subpath"):
            eff_subpath = str(rf_data["subpath"])
        if eff_target_name is None and rf_data.get("target_name"):
            eff_target_name = str(rf_data["target_name"])
        if eff_task_id is None and rf_data.get("task_id"):
            eff_task_id = str(rf_data["task_id"]).strip()
        if eff_idem is None and rf_data.get("idempotency_key"):
            eff_idem = str(rf_data["idempotency_key"]).strip()
        if not eff_note and rf_data.get("note"):
            eff_note = str(rf_data["note"])

    allowed_roots, resolved_tid = _allowed_source_roots_for_controlled_request(
        config, caller_binding=caller_binding, task_id=eff_task_id
    )

    if not eff_gid or not str(eff_gid).strip():
        active_grants = [
            g["grant_id"] for g in list_drive_grants(config)["grants"] if g.get("status") == "ACTIVE"
        ]
        raise GovernanceError(
            "DRIVE_GRANT_REQUIRED",
            "controlled delivery requires an explicit registered ACTIVE --drive-grant-id "
            "(never falls back to another grant or Drive root)",
            extra={"active_grant_ids": active_grants},
            next_steps=[
                "Inspect registered grants with `agent-session grant list`.",
                "If no grant covers your target folder, ask the user/host admin to register one via `agent-session grant register`.",
            ],
        )

    grant_rec = load_and_verify_drive_grant(config, str(eff_gid).strip(), require_active=True, access="write")
    grant_dict = dict(grant_rec["grant"])
    resolved_gid = str(grant_rec["grant_id"])
    grant_sha256 = str(grant_rec["grant_sha256"])

    caller_mode = str(caller_binding["detected_mode"])
    _enforce_drive_grant_constraints(
        config,
        grant_id=resolved_gid,
        grant_dict=grant_dict,
        principal_type=principal_type,
        client_id=str(caller_binding["client_id"]),
        source_mode=caller_mode,
        admitted_task_id=resolved_tid,
        task_key=caller_binding.get("task_key"),
    )

    assert eff_source is not None
    if _has_control_or_shell_meta(eff_source):
        raise GovernanceError("DELIVER_INVALID_SOURCE", f"source path contains forbidden characters: {eff_source!r}")
    expanded_src = Path(os.path.expanduser(eff_source))
    if not expanded_src.is_absolute():
        if len(allowed_roots) == 1:
            expanded_src = allowed_roots[0] / expanded_src
        else:
            expanded_src = Path.cwd() / expanded_src

    extra_forbidden = (config.governance_root, config.storage.state_root)
    raw, meta = _safe_read_and_hash_single_file(
        expanded_src,
        max_file_bytes=int(grant_dict["max_file_bytes"]),
        extra_forbidden_roots=extra_forbidden,
        scan_content=bool(grant_dict.get("require_secret_scan", True)),
        forbid_git_markers=True,
    )
    src_path = Path(meta["source_path"])
    if _is_inside_canonical_checkout(src_path, config):
        raise GovernanceError(
            "CANONICAL_SOURCE_FORBIDDEN",
            f"refusing to deliver a file inside protected canonical checkout: {src_path}",
        )

    eff_allowed_roots = list(allowed_roots)
    pin_spec = grant_dict.get("pinned_source_file")
    if (
        isinstance(pin_spec, dict)
        and principal_type != "strict_crs"
        and str(src_path.resolve(strict=False)) == str(Path(str(pin_spec["path"])).expanduser().resolve(strict=False))
    ):
        eff_allowed_roots.append(src_path.parent.resolve(strict=False))
    matched_root = _ensure_path_within_roots(
        src_path, eff_allowed_roots, code="DELIVER_SOURCE_OUTSIDE_SCOPE", label="source file"
    )

    task_outbox_root: Path | None = None
    if caller_binding.get("bound_outbox_dir"):
        task_outbox_root = Path(str(caller_binding["bound_outbox_dir"])).resolve(strict=False)
    elif resolved_tid:
        with suppress(GovernanceError):
            trec_ob = load_and_verify_task(config, resolved_tid)
            ob_dir_str = (trec_ob.get("write_scope") or {}).get("outbox_dir")
            if ob_dir_str:
                task_outbox_root = Path(str(ob_dir_str)).resolve(strict=False)

    # Check source root intersection & pinned file exact match (defer single-use check until after idempotency lookup).
    _enforce_drive_grant_constraints(
        config,
        grant_id=resolved_gid,
        grant_dict={k: v for k, v in grant_dict.items() if k != "pinned_source_file"},
        principal_type=principal_type,
        client_id=str(caller_binding["client_id"]),
        source_mode=caller_mode,
        admitted_task_id=resolved_tid,
        task_key=caller_binding.get("task_key"),
        source_files=[meta],
        task_outbox_root=task_outbox_root,
    )
    if isinstance(pin_spec, dict):
        actual_path = str(src_path.resolve(strict=False))
        expected_path = str(Path(str(pin_spec["path"])).expanduser().resolve(strict=False))
        if (
            actual_path != expected_path
            or str(meta["sha256"]).lower() != str(pin_spec["sha256"]).lower()
            or int(meta["bytes"]) != int(pin_spec["size_bytes"])
        ):
            raise GovernanceError(
                "PINNED_SOURCE_MISMATCH",
                f"source file does not match pinned_source_file on drive-grant/v1 {resolved_gid!r}",
            )

    norm_subpath = _validate_utf8_subpath(eff_subpath)
    norm_target_name = _validate_utf8_target_name(eff_target_name if eff_target_name is not None else src_path.name)
    meta["relative_path"] = norm_target_name

    base_dest = f"{grant_dict['remote']}{grant_dict['allowed_prefix']}"
    dest_dir = f"{base_dest}/{norm_subpath}" if norm_subpath else base_dest
    norm_dest, remote, sub_rel, target_fid = _validate_gov_destination(dest_dir, grant_dict)

    norm_idem: str | None = None
    if eff_idem is not None and str(eff_idem).strip():
        norm_idem = str(eff_idem).strip()
        if not _VALID_IDEM_KEY_RE.fullmatch(norm_idem):
            raise GovernanceError("INVALID_IDEMPOTENCY_KEY", f"invalid idempotency_key: {eff_idem!r}")

    req_fp = hashlib.sha256(
        rw.canonical_json_bytes(
            {
                "drive_grant_id": resolved_gid,
                "drive_grant_sha256": grant_sha256,
                "destination": norm_dest,
                "target_name": norm_target_name,
                "sha256": meta["sha256"],
                "bytes": meta["bytes"],
            }
        )
    ).hexdigest()

    key = _ensure_gov_key(config.governance_root)
    reg_lock = config.governance_root / "deliveries" / "registry.lock"
    existing_match_id: str | None = None
    existing_match_rec: dict[str, Any] | None = None

    with rw._file_lock(reg_lock):
        if norm_idem is not None:
            for existing in _list_all_deliveries_unchecked(config):
                if existing.get("kind") != "controlled-request":
                    continue
                if existing.get("idempotency_key") != norm_idem:
                    continue
                if not _delivery_belongs_to_principal(existing, caller_binding, config=config):
                    raise GovernanceError(
                        "CALLER_TASK_SCOPE_DENIED",
                        f"idempotency_key {norm_idem!r} belongs to another principal/task",
                    )
                if existing.get("request_fingerprint_sha256") != req_fp:
                    raise GovernanceError(
                        "IDEMPOTENCY_CONFLICT",
                        f"idempotency_key {norm_idem!r} was already used by delivery "
                        f"{existing['delivery_id']!r} with different content or destination",
                    )
                existing_match_id = str(existing["delivery_id"])
                existing_match_rec = existing
                break

        if existing_match_id is None:
            _check_single_use_grant_not_exhausted(
                config,
                grant_id=resolved_gid,
                grant_dict=grant_dict,
            )
            did = _validate_gov_id(
                delivery_id or f"req-{secrets.token_hex(6)}",
                field_name="delivery_id",
                code="INVALID_DELIVERY_ID",
            )
            ddir, mpath, apath, _lpath, pdir = _delivery_paths(config.governance_root, did)
            if ddir.exists() or ddir.is_symlink():
                raise GovernanceError("DELIVERY_ALREADY_EXISTS", f"delivery_id {did!r} already exists")
            _ensure_gov_private_dir(ddir, create=True)
            try:
                sealed_files = _write_sealed_payload(pdir, [(raw, meta)])
                now = rw._now_iso()
                strict_crs = bool(caller_binding["strict_crs"])
                init_status = "REQUESTED_AWAITING_HOST_EXECUTION" if strict_crs else "REQUESTED"
                exec_mode = "awaiting_host_execution" if strict_crs else "on_demand_host"
                persisted_binding = {
                    k: v for k, v in caller_binding.items() if k != "lineage_identities"
                }
                persisted_binding["declared_task_id"] = eff_task_id
                record: dict[str, Any] = {
                    "schema_version": GOVERNANCE_SCHEMA_VERSION,
                    "contract": ARTIFACT_DELIVERY_CONTRACT,
                    "record_version": 0,
                    "delivery_id": did,
                    "kind": "controlled-request",
                    "status": init_status,
                    "execution_mode": exec_mode,
                    "owner_uid": os.getuid(),
                    "created_at": now,
                    "updated_at": now,
                    "caller_binding": persisted_binding,
                    "task_id": resolved_tid,
                    "session_id": caller_binding.get("ancestor_session_id"),
                    "client_id": str(caller_binding["client_id"]),
                    "source_mode": caller_mode,
                    "allowed_source_root": str(matched_root),
                    "source_spec": norm_target_name,
                    "target_name": norm_target_name,
                    "subpath": norm_subpath,
                    "idempotency_key": norm_idem,
                    "request_fingerprint_sha256": req_fp,
                    "drive_grant_id": resolved_gid,
                    "drive_grant_sha256": grant_sha256,
                    "drive_grant": grant_dict,
                    "quota_scope": str(grant_dict.get("quota_scope") or DRIVE_GRANT_QUOTA_SCOPE),
                    "correlation_refs": _build_correlation_refs(
                        source_mode=caller_mode,
                        allocation_id=caller_binding.get("allocation_id"),
                        task_key=caller_binding.get("task_key"),
                        authority_key=caller_binding.get("authority_key"),
                        worktree_path=caller_binding.get("linked_worktree_root"),
                        lease_id=caller_binding.get("lease_id"),
                        drive_grant_id=resolved_gid,
                        drive_grant_sha256=grant_sha256,
                        target_folder_id=target_fid,
                    ),
                    "destination": norm_dest,
                    "remote": remote,
                    "sub_rel": sub_rel,
                    "target_folder_id": target_fid,
                    "files": sealed_files,
                    "attempt_count": 0,
                    "active_operation": None,
                    "host_dispatch": None,
                    "receipts": [],
                    "final_receipt": None,
                    "note": eff_note,
                }
                _sign_and_write_delivery(mpath, record, key)
                _append_gov_audit(
                    apath,
                    key,
                    {
                        "at": now,
                        "event": "delivery_request_created",
                        "delivery_id": did,
                        "principal_type": principal_type,
                        "client_id": str(caller_binding["client_id"]),
                        "drive_grant_id": resolved_gid,
                        "drive_grant_sha256": grant_sha256,
                        "destination": norm_dest,
                        "target_name": norm_target_name,
                        "sha256": meta["sha256"],
                        "bytes": meta["bytes"],
                        "execution_mode": exec_mode,
                        "idempotency_key": norm_idem,
                    },
                )
            except Exception:
                rw._unseal_and_remove_tree(ddir)
                raise
        else:
            did = existing_match_id
            assert existing_match_rec is not None
            record = existing_match_rec

    if existing_match_rec is not None and existing_match_rec.get("status") == "VERIFIED_DELIVERED":
        return {
            "ok": True,
            "command": "deliver.request",
            "delivery_id": did,
            "status": "VERIFIED_DELIVERED",
            "idempotent_replay": True,
            "execution_mode": existing_match_rec.get("execution_mode"),
            "destination": existing_match_rec["destination"],
            "target_name": existing_match_rec.get("target_name"),
            "drive_grant_id": existing_match_rec.get("drive_grant_id"),
            "receipt": existing_match_rec.get("final_receipt"),
            "next_steps": [],
            "delivery": existing_match_rec,
        }

    # Inside strict canonical-readonly (Model-Only proxy), NEVER execute rclone in-process;
    # queue host-dispatch trigger and honor real --wait polling when requested.
    if caller_binding["strict_crs"]:
        dispatched_to_host = False
        if execute or wait:
            disp_req = request_delivery_host_dispatch(config, did)
            record = disp_req["delivery"]
            dispatched_to_host = True

        wait_completed = False
        wait_timed_out = False
        if wait:
            if config.delivery_wait_hook is not None:
                config.delivery_wait_hook(did)
            deadline = time.monotonic() + max(0.05, float(config.delivery_wait_timeout_seconds))
            interval = max(0.01, float(config.delivery_wait_poll_interval_seconds))
            while True:
                latest, _k2, _mp2, _ap2, _lp2, _pd2 = load_and_verify_delivery(config, did)
                record = latest
                hd_state = str((latest.get("host_dispatch") or {}).get("state") or "")
                if latest["status"] in {"VERIFIED_DELIVERED", "PARTIAL_FAILED", "VERIFICATION_FAILED"} or hd_state == "FAILED":
                    wait_completed = True
                    break
                if time.monotonic() >= deadline:
                    wait_timed_out = True
                    break
                time.sleep(min(interval, max(0.01, deadline - time.monotonic())))

        cur_status = str(record["status"])
        crs_out: dict[str, Any] = {
            "ok": True,
            "command": "deliver.request",
            "delivery_id": did,
            "status": cur_status,
            "idempotent_replay": existing_match_rec is not None,
            "execution_mode": "awaiting_host_execution",
            "dispatched_to_host_worker": dispatched_to_host,
            "wait_completed": wait_completed,
            "wait_timed_out": wait_timed_out,
            "destination": record["destination"],
            "target_name": norm_target_name,
            "drive_grant_id": resolved_gid,
            "drive_grant_sha256": grant_sha256,
            "next_steps": _delivery_next_steps(
                did, status=cur_status, principal_type=principal_type
            ),
            "delivery": record,
        }
        if record.get("final_receipt") is not None:
            crs_out["receipt"] = record["final_receipt"]
        return crs_out

    # On-demand host execution path (bare canonical / managed-worktree / host terminal, zero daemon!).
    dry_run_receipt: dict[str, Any] | None = None
    final_exec: dict[str, Any] | None = None
    if dry_run:
        final_exec = _execute_request_bound_delivery(config, delivery_id=did, dry_run=True)
        dry_run_receipt = final_exec.get("receipt")
    elif execute:
        # Mandatory dry-run precheck before first real upload.
        if int(record.get("attempt_count", 0)) == 0:
            dr_res = _execute_request_bound_delivery(config, delivery_id=did, dry_run=True)
            dry_run_receipt = dr_res.get("receipt")
        final_exec = _execute_request_bound_delivery(config, delivery_id=did, dry_run=False)

    refreshed, _k, _mp, _ap, _lp, _pd = load_and_verify_delivery(config, did)
    out: dict[str, Any] = {
        "ok": True,
        "command": "deliver.request",
        "delivery_id": did,
        "status": refreshed["status"],
        "idempotent_replay": existing_match_rec is not None and not execute and not dry_run,
        "execution_mode": refreshed.get("execution_mode", "on_demand_host"),
        "destination": refreshed["destination"],
        "target_name": norm_target_name,
        "drive_grant_id": resolved_gid,
        "drive_grant_sha256": grant_sha256,
        "delivery": refreshed,
    }
    if dry_run_receipt is not None:
        out["dry_run_receipt"] = dry_run_receipt
    if final_exec is not None:
        out["receipt"] = final_exec.get("receipt")
        out["next_steps"] = _delivery_next_steps(
            did, status=str(refreshed["status"]), principal_type=principal_type
        )
    else:
        out["next_steps"] = _delivery_next_steps(
            did, status=str(refreshed["status"]), principal_type=principal_type
        )
    return out


def status_delivery(
    config: GovernanceConfig,
    delivery_id: str,
    *,
    verbose: bool = False,
    host_admin: bool = False,
) -> dict[str, Any]:
    """Read-only delivery status check enforcing unified principal & task/session scope."""
    caller_binding, _active = _resolve_delivery_principal(config, host_admin=host_admin)
    principal_type = str(caller_binding["principal_type"])
    did = _validate_gov_id(delivery_id, field_name="delivery_id", code="INVALID_DELIVERY_ID")
    _ddir, _mp, _ap, lock_path, pdir = _delivery_paths(config.governance_root, did)
    with rw._file_lock(lock_path):
        record, key, _mpath, apath, _lp, _pd = load_and_verify_delivery(config, did)
        events = _verify_gov_audit(apath, key)
        if record.get("kind") != "external-remote-reconciliation":
            _verify_sealed_payload(pdir, list(record["files"]))

    if not _delivery_belongs_to_principal(record, caller_binding, config=config):
        raise GovernanceError(
            "CALLER_TASK_SCOPE_DENIED",
            f"delivery {did!r} does not belong to the current caller principal ({principal_type})",
        )

    active_op = record.get("active_operation")
    active_alive = bool(
        isinstance(active_op, dict) and rw.is_process_identity_alive(active_op.get("owner_process"))
    )

    grant_status = "UNLINKED"
    gid = record.get("drive_grant_id")
    if isinstance(gid, str) and gid:
        try:
            grec = load_and_verify_drive_grant(config, gid, require_active=False)
            grant_status = str(grec.get("status") or "UNKNOWN")
        except GovernanceError as exc:
            grant_status = "MISSING" if exc.code == "DRIVE_GRANT_NOT_FOUND" else f"ERROR:{exc.code}"

    next_steps = _delivery_next_steps(
        did,
        status=str(record["status"]),
        principal_type=principal_type,
        grant_status=grant_status,
        active_dead=bool(active_op is not None and not active_alive),
    )

    out: dict[str, Any] = {
        "ok": True,
        "command": "deliver.status",
        "delivery_id": did,
        "kind": record.get("kind"),
        "status": record["status"],
        "execution_mode": record.get("execution_mode"),
        "drive_grant_id": gid,
        "drive_grant_sha256": record.get("drive_grant_sha256"),
        "grant_status": grant_status,
        "active_process_alive": active_alive,
        "attempt_count": int(record.get("attempt_count", 0)),
        "destination": record.get("destination"),
        "target_folder_id": record.get("target_folder_id"),
        "host_dispatch": record.get("host_dispatch"),
        "final_receipt": record.get("final_receipt"),
        "next_steps": next_steps,
    }
    if verbose:
        out["delivery"] = record
        out["audit_events"] = events
    return out


def _read_remote_file_bytes(
    remote_file_spec: str,
    target_folder_id: str,
    config: GovernanceConfig,
    *,
    max_bytes: int,
) -> bytes:
    """Bounded read-only `rclone cat` in memory (never writes to disk or mutates Drive)."""
    args = [
        "cat",
        "--drive-root-folder-id",
        target_folder_id,
        remote_file_spec,
    ]
    if config.rclone_bytes_runner is not None:
        rc, raw, err = config.rclone_bytes_runner(args)
        if rc != 0:
            raise GovernanceError("RCLONE_READBACK_FAILED", f"rclone cat failed (rc={rc}): {err[:240]}")
        if len(raw) > max_bytes:
            raise GovernanceError("REMOTE_FILE_TOO_LARGE", f"remote file exceeds max scan limit ({len(raw)} > {max_bytes})")
        return raw
    if config.storage.rclone_runner is not None:
        rc, out_s, err_s = config.storage.rclone_runner(args)
        if rc != 0:
            raise GovernanceError("RCLONE_READBACK_FAILED", f"rclone cat failed (rc={rc}): {err_s[:240]}")
        raw = out_s.encode("utf-8")
        if len(raw) > max_bytes:
            raise GovernanceError("REMOTE_FILE_TOO_LARGE", f"remote file exceeds max scan limit ({len(raw)} > {max_bytes})")
        return raw

    rclone = rw._rclone_bin(config.storage)
    try:
        proc = subprocess.run(
            [rclone, *args],
            capture_output=True,
            timeout=120.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GovernanceError("RCLONE_READBACK_FAILED", f"rclone cat failed: {exc}") from exc
    if proc.returncode != 0:
        err_msg = proc.stderr.decode("utf-8", errors="replace").strip()[:240]
        raise GovernanceError("RCLONE_READBACK_FAILED", f"rclone cat failed (rc={proc.returncode}): {err_msg}")
    if len(proc.stdout) > max_bytes:
        raise GovernanceError(
            "REMOTE_FILE_TOO_LARGE",
            f"remote file exceeds max scan limit ({len(proc.stdout)} > {max_bytes})",
        )
    return proc.stdout


def reconcile_remote_delivery(
    config: GovernanceConfig,
    *,
    drive_grant_id: str,
    remote_path: str,
    remote_file_id: str,
    delivery_channel: str,
    origin_client_id: str,
    origin_session_id: str,
    origin_task_id: str,
    expected_bytes: int | None = None,
    expected_md5: str | None = None,
    expected_sha256: str | None = None,
    post_hoc_remote_scan: bool = True,
    delivery_id: str | None = None,
    note: str = "",
) -> dict[str, Any]:
    """Host-admin-only read-only reconciliation for already-uploaded external Drive objects (zero re-upload)."""
    caller = _ensure_trusted_host_caller(config)

    if delivery_channel not in EXTERNAL_RECONCILE_CHANNELS:
        raise GovernanceError(
            "INVALID_DELIVERY_CHANNEL",
            f"unsupported delivery_channel {delivery_channel!r}; expected one of {list(EXTERNAL_RECONCILE_CHANNELS)}",
        )
    norm_client = origin_client_id.strip().lower()
    if norm_client in rw.FORBIDDEN_CLIENTS or norm_client not in rw.ALLOWED_CLIENTS:
        raise GovernanceError("INVALID_PROVENANCE", f"unsupported or forbidden origin_client_id {origin_client_id!r}")
    if not origin_session_id.strip() or not origin_task_id.strip():
        raise GovernanceError("INVALID_PROVENANCE", "--origin-session-id and --origin-task-id are required")
    if not _VALID_DRIVE_ID_RE.fullmatch(remote_file_id.strip()):
        raise GovernanceError("INVALID_REMOTE_FILE_ID", f"invalid remote_file_id: {remote_file_id!r}")
    norm_fid = remote_file_id.strip()

    if expected_bytes is not None and expected_bytes < 0:
        raise GovernanceError("INVALID_ARTIFACT_IDENTITY", "--expected-bytes must be non-negative")
    norm_exp_md5: str | None = None
    if expected_md5 is not None:
        norm_exp_md5 = expected_md5.strip().lower()
        if not _HEX32_RE.fullmatch(norm_exp_md5):
            raise GovernanceError("INVALID_ARTIFACT_IDENTITY", "--expected-md5 must be 32 hex chars")
    norm_exp_sha: str | None = None
    if expected_sha256 is not None:
        norm_exp_sha = expected_sha256.strip().lower()
        if not _HEX64_RE.fullmatch(norm_exp_sha):
            raise GovernanceError("INVALID_ARTIFACT_IDENTITY", "--expected-sha256 must be 64 hex chars")

    norm_rpath = _validate_utf8_subpath(remote_path)
    if not norm_rpath:
        raise GovernanceError("DELIVER_INVALID_DESTINATION", "--remote-path must be a non-empty relative path")

    grant_rec = load_and_verify_drive_grant(config, drive_grant_id.strip(), require_active=True, access="write")
    grant_dict = dict(grant_rec["grant"])
    resolved_gid = str(grant_rec["grant_id"])
    grant_sha256 = str(grant_rec["grant_sha256"])
    remote = str(grant_dict["remote"])
    allowed_prefix = str(grant_dict["allowed_prefix"])
    target_fid = str(grant_dict["target_folder_id"])

    # 1. Verify parent folder ID live (read-only).
    try:
        live_fid = rw._resolve_drive_folder_id(remote, allowed_prefix, config.storage)
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc
    if live_fid != target_fid:
        raise GovernanceError(
            "DRIVE_FOLDER_ID_MISMATCH",
            f"live Drive folder ID for {remote}{allowed_prefix} is {live_fid!r}, expected {target_fid!r}",
        )

    # 2. List remote files strictly read-only with hashes inside target_folder_id.
    parent_rel = str(Path(norm_rpath).parent.as_posix())
    if parent_rel == ".":
        parent_rel = ""
    file_name = Path(norm_rpath).name
    remote_list_target = f"{remote}{parent_rel}"
    try:
        remote_entries = rw._list_remote_files(
            remote_list_target,
            target_fid,
            config.storage,
            with_hash=True,
            allow_missing_dir=False,
        )
    except rw.WorkspaceError as exc:
        raise GovernanceError(exc.code, exc.reason) from exc

    rem = remote_entries.get(file_name)
    if rem is None:
        raise GovernanceError(
            "REMOTE_OBJECT_NOT_FOUND",
            f"remote object {norm_rpath!r} not found under grant {resolved_gid!r} (folder_id={target_fid})",
        )
    if rem.get("_duplicate_remote_path") is True:
        raise GovernanceError(
            "DRIVE_REMOTE_AMBIGUOUS",
            f"duplicate remote Drive objects exist for {norm_rpath!r}; manual inspection required",
        )
    actual_fid = str(rem.get("ID") or "").strip()
    if actual_fid != norm_fid:
        raise GovernanceError(
            "REMOTE_FILE_ID_MISMATCH",
            f"remote object ID mismatch for {norm_rpath!r}: remote={actual_fid!r}, expected={norm_fid!r}",
        )
    rem_size = rem.get("Size")
    if not isinstance(rem_size, int) or rem_size < 0:
        raise GovernanceError("REMOTE_METADATA_INVALID", f"invalid remote Size for {norm_rpath!r}: {rem_size!r}")
    hashes = rem.get("Hashes") or {}
    rem_md5 = str(hashes.get("md5") or hashes.get("MD5") or "").strip().lower()
    if not _HEX32_RE.fullmatch(rem_md5):
        raise GovernanceError("REMOTE_METADATA_INVALID", f"remote MD5 unavailable for {norm_rpath!r}")

    if expected_bytes is not None and rem_size != expected_bytes:
        raise GovernanceError(
            "ARTIFACT_IDENTITY_MISMATCH",
            f"remote byte size mismatch: expected={expected_bytes}, actual={rem_size}",
        )
    if norm_exp_md5 is not None and rem_md5 != norm_exp_md5:
        raise GovernanceError(
            "ARTIFACT_IDENTITY_MISMATCH",
            f"remote MD5 mismatch: expected={norm_exp_md5}, actual={rem_md5}",
        )

    # 3. Dedup check on (drive_grant_id, remote_file_id, remote_md5).
    key = _ensure_gov_key(config.governance_root)
    reg_lock = config.governance_root / "deliveries" / "registry.lock"
    with rw._file_lock(reg_lock):
        for existing in _list_all_deliveries_unchecked(config):
            if existing.get("kind") != "external-remote-reconciliation":
                continue
            ph = existing.get("post_hoc_checks") or {}
            if (
                existing.get("drive_grant_id") == resolved_gid
                and ph.get("remote_file_id") == norm_fid
                and ph.get("remote_md5") == rem_md5
            ):
                return {
                    "ok": True,
                    "command": "deliver.reconcile_remote",
                    "delivery_id": existing["delivery_id"],
                    "status": existing["status"],
                    "idempotent_replay": True,
                    "re_uploaded": False,
                    "delivery": existing,
                }

    # 4. Optional bounded in-memory post-hoc read-only scan (zero disk write, zero remote mutation).
    rem_sha256: str | None = None
    scan_status = "NOT_RUN"
    scan_findings: list[str] = []
    if post_hoc_remote_scan:
        max_scan_bytes = int(grant_dict["max_file_bytes"])
        if rem_size > max_scan_bytes:
            raise GovernanceError(
                "REMOTE_FILE_TOO_LARGE",
                f"remote file size {rem_size} exceeds grant max_file_bytes {max_scan_bytes} for post-hoc scan",
            )
        raw_bytes = _read_remote_file_bytes(f"{remote}{norm_rpath}", target_fid, config, max_bytes=max_scan_bytes)
        if len(raw_bytes) != rem_size:
            raise GovernanceError(
                "RCLONE_READBACK_FAILED",
                f"rclone cat byte length mismatch: expected={rem_size}, got={len(raw_bytes)}",
            )
        if hashlib.md5(raw_bytes).hexdigest() != rem_md5:
            raise GovernanceError(
                "RCLONE_READBACK_FAILED",
                f"rclone cat MD5 mismatch against lsjson metadata for {norm_rpath!r}",
            )
        rem_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        if norm_exp_sha is not None and rem_sha256 != norm_exp_sha:
            raise GovernanceError(
                "ARTIFACT_IDENTITY_MISMATCH",
                f"remote SHA-256 mismatch: expected={norm_exp_sha}, actual={rem_sha256}",
            )
        try:
            scan_bytes_for_sensitive_or_protected_data(raw_bytes, norm_rpath)
            scan_status = "CLEAN"
        except GovernanceError as exc:
            scan_status = "FINDINGS"
            scan_findings.append(f"{exc.code}: {exc.reason}")
    elif norm_exp_sha is not None:
        raise GovernanceError(
            "INVALID_ARTIFACT_IDENTITY",
            "--expected-sha256 requires --post-hoc-remote-scan to verify remote content hash",
        )

    final_status = (
        "RECONCILED_EXTERNAL_SENSITIVE_ALERT"
        if scan_status == "FINDINGS"
        else "RECONCILED_EXTERNAL_READONLY"
    )
    now = rw._now_iso()
    full_dest = f"{remote}{allowed_prefix}/{norm_rpath}"
    drive_url = f"https://drive.google.com/file/d/{norm_fid}/view"
    pre_upload_checks = {
        "secret_scan": False,
        "overwrite_guard": False,
        "grant_enforced_pre_upload": False,
        "claimed_retroactively": False,
    }
    post_hoc_checks = {
        "verified_at": now,
        "remote_exists": True,
        "parent_folder_id_verified": True,
        "duplicate_remote_path": False,
        "remote_file_id": norm_fid,
        "remote_file_id_matched": True,
        "remote_path": norm_rpath,
        "remote_size": rem_size,
        "remote_md5": rem_md5,
        "remote_sha256": rem_sha256,
        "remote_mod_time": rem.get("ModTime"),
        "remote_mime_type": rem.get("MimeType"),
        "drive_url": drive_url,
        "post_hoc_secret_scan": scan_status,
        "post_hoc_scan_findings": scan_findings,
    }
    receipt = {
        "receipt_id": f"reconcile-{secrets.token_hex(6)}",
        "at": now,
        "status": final_status,
        "re_uploaded": False,
        "governance_compliance": "EXTERNAL_UNMANAGED_CHANNEL",
        "delivery_channel": delivery_channel,
        "destination": full_dest,
        "target_folder_id": target_fid,
        "drive_grant_id": resolved_gid,
        "drive_grant_sha256": grant_sha256,
        "remote_file_id": norm_fid,
        "drive_url": drive_url,
        "remote_size": rem_size,
        "remote_md5": rem_md5,
        "remote_sha256": rem_sha256,
        "pre_upload_checks": pre_upload_checks,
        "post_hoc_checks": post_hoc_checks,
    }

    did = _validate_gov_id(
        delivery_id or f"reconcile-{secrets.token_hex(6)}",
        field_name="delivery_id",
        code="INVALID_DELIVERY_ID",
    )
    ddir, mpath, apath, _lpath, _pdir = _delivery_paths(config.governance_root, did)
    with rw._file_lock(reg_lock):
        if ddir.exists() or ddir.is_symlink():
            raise GovernanceError("DELIVERY_ALREADY_EXISTS", f"delivery_id {did!r} already exists")
        _ensure_gov_private_dir(ddir, create=True)
    try:
        record: dict[str, Any] = {
            "schema_version": GOVERNANCE_SCHEMA_VERSION,
            "contract": ARTIFACT_DELIVERY_CONTRACT,
            "record_version": 0,
            "delivery_id": did,
            "kind": "external-remote-reconciliation",
            "status": final_status,
            "governance_compliance": "EXTERNAL_UNMANAGED_CHANNEL",
            "delivery_channel": delivery_channel,
            "re_uploaded": False,
            "owner_uid": os.getuid(),
            "created_at": now,
            "updated_at": now,
            "reconciled_by": caller,
            "task_id": None,
            "session_id": origin_session_id.strip(),
            "client_id": norm_client,
            "source_mode": "legacy-recovery",
            "provenance": {
                "origin_task_id": origin_task_id.strip(),
                "origin_session_id": origin_session_id.strip(),
                "origin_client_id": norm_client,
                "delivery_channel": delivery_channel,
            },
            "drive_grant_id": resolved_gid,
            "drive_grant_sha256": grant_sha256,
            "drive_grant": grant_dict,
            "correlation_refs": _build_correlation_refs(
                source_mode="legacy-recovery",
                drive_grant_id=resolved_gid,
                drive_grant_sha256=grant_sha256,
                target_folder_id=target_fid,
            ),
            "destination": full_dest,
            "remote": remote,
            "sub_rel": norm_rpath,
            "target_folder_id": target_fid,
            "files": [],
            "pre_upload_checks": pre_upload_checks,
            "post_hoc_checks": post_hoc_checks,
            "attempt_count": 0,
            "active_operation": None,
            "receipts": [receipt],
            "final_receipt": receipt,
            "note": note,
        }
        _sign_and_write_delivery(mpath, record, key)
        _append_gov_audit(
            apath,
            key,
            {
                "at": now,
                "event": "delivery_reconcile_remote",
                "delivery_id": did,
                "status": final_status,
                "drive_grant_id": resolved_gid,
                "drive_grant_sha256": grant_sha256,
                "remote_path": norm_rpath,
                "remote_file_id": norm_fid,
                "remote_size": rem_size,
                "remote_md5": rem_md5,
                "remote_sha256": rem_sha256,
                "delivery_channel": delivery_channel,
                "post_hoc_secret_scan": scan_status,
                "pre_upload_secret_scan": False,
                "re_uploaded": False,
            },
        )
    except Exception:
        rw._unseal_and_remove_tree(ddir)
        raise

    return {
        "ok": True,
        "command": "deliver.reconcile_remote",
        "delivery_id": did,
        "status": final_status,
        "idempotent_replay": False,
        "re_uploaded": False,
        "receipt": receipt,
        "delivery": record,
    }


def recover_delivery(
    config: GovernanceConfig,
    delivery_id: str,
    *,
    execute: bool = False,
    host_admin: bool = False,
) -> dict[str, Any]:
    """Reconcile an interrupted delivery after crash/SIGKILL while enforcing unified principal scope."""
    caller_binding, _active = _resolve_delivery_principal(config, host_admin=host_admin)
    principal_type = str(caller_binding["principal_type"])
    did = _validate_gov_id(delivery_id, field_name="delivery_id", code="INVALID_DELIVERY_ID")
    _ddir, _mp, _ap, lock_path, pdir = _delivery_paths(config.governance_root, did)
    now = rw._now_iso()
    recovered = False
    with rw._file_lock(lock_path):
        record, key, mpath, apath, _lp, _pd = load_and_verify_delivery(config, did)
        _verify_gov_audit(apath, key)
        if record.get("kind") == "external-remote-reconciliation":
            raise GovernanceError(
                "READONLY_RECONCILIATION_NOT_EXECUTABLE",
                f"delivery {did!r} is a read-only external reconciliation record and needs no execution recovery",
            )
        if not _delivery_belongs_to_principal(record, caller_binding, config=config):
            raise GovernanceError(
                "CALLER_TASK_SCOPE_DENIED",
                f"delivery {did!r} does not belong to the current caller principal ({principal_type})",
            )
        active_op = record.get("active_operation")
        if active_op is not None:
            if rw.is_process_identity_alive(active_op.get("owner_process")):
                raise GovernanceError(
                    "RECOVERY_BLOCKED_LIVE_PROCESS",
                    f"cannot recover delivery {did!r}: owner process is still alive",
                    recovery_state="LIVE_PROCESS_ACTIVE",
                )
            record["active_operation"] = None
            record["status"] = "PARTIAL_INTERRUPTED"
            record["receipts"].append(
                {
                    "receipt_id": active_op.get("receipt_id", f"rcpt-{secrets.token_hex(6)}"),
                    "at": now,
                    "status": "PARTIAL_INTERRUPTED",
                    "dry_run": bool(active_op.get("dry_run", False)),
                    "note": "delivery interrupted before confirmation; retry with execute for idempotent reconciliation",
                }
            )
            record["updated_at"] = now
            _sign_and_write_delivery(mpath, record, key)
            _append_gov_audit(
                apath,
                key,
                {
                    "at": now,
                    "event": "delivery_recover",
                    "delivery_id": did,
                    "status": "PARTIAL_INTERRUPTED",
                    "attempt_count": record.get("attempt_count", 0),
                },
            )
            recovered = True
        cur_kind = str(record.get("kind") or "")
        cur_status = str(record["status"])
        cur_attempts = int(record.get("attempt_count", 0))

    if execute:
        if cur_kind != "controlled-request":
            raise GovernanceError(
                "RECOVER_EXECUTE_UNSUPPORTED",
                f"--execute on recover is only supported for controlled-request deliveries (got {cur_kind!r})",
            )
        if caller_binding["strict_crs"]:
            disp = request_delivery_host_dispatch(config, did)
            return {
                "ok": True,
                "command": "deliver.recover",
                "delivery_id": did,
                "recovered": recovered,
                "status": disp["status"],
                "attempt_count": cur_attempts,
                "execution_deferred_strict_crs": True,
                "dispatched_to_host_worker": True,
                "next_steps": _delivery_next_steps(
                    did, status=str(disp["status"]), principal_type=principal_type
                ),
            }
        # Verify sealed payload & active grant before executing idempotent reconciliation/upload.
        _verify_sealed_payload(pdir, list(record["files"]))
        exec_res = _execute_request_bound_delivery(config, delivery_id=did, dry_run=False)
        return {
            "ok": True,
            "command": "deliver.recover",
            "delivery_id": did,
            "recovered": recovered,
            "executed": True,
            "status": exec_res["status"],
            "recovered_idempotently": bool(exec_res.get("recovered_idempotently")),
            "idempotent_replay": bool(exec_res.get("idempotent_replay")),
            "receipt": exec_res.get("receipt"),
            "next_steps": _delivery_next_steps(
                did, status=str(exec_res["status"]), principal_type=principal_type
            ),
        }

    return {
        "ok": True,
        "command": "deliver.recover",
        "delivery_id": did,
        "recovered": recovered,
        "status": cur_status,
        "attempt_count": cur_attempts,
        "next_steps": _delivery_next_steps(
            did, status=cur_status, principal_type=principal_type
        ),
    }


def inspect_delivery(config: GovernanceConfig, delivery_id: str) -> dict[str, Any]:
    did = _validate_gov_id(delivery_id, field_name="delivery_id", code="INVALID_DELIVERY_ID")
    _ddir, _mp, _ap, lock_path, pdir = _delivery_paths(config.governance_root, did)
    with rw._file_lock(lock_path):
        record, key, _mpath, apath, _lp, _pd = load_and_verify_delivery(config, did)
        events = _verify_gov_audit(apath, key)
        is_reconcile = record.get("kind") == "external-remote-reconciliation"
        if not is_reconcile:
            _verify_sealed_payload(pdir, list(record["files"]))
    return {
        "ok": True,
        "command": "deliver.inspect",
        "delivery_mac_verified": True,
        "payload_integrity_verified": None if is_reconcile else True,
        "audit_chain_verified": True,
        "delivery": record,
        "audit_events": events,
    }


def list_deliveries(
    config: GovernanceConfig,
    *,
    task_id: str | None = None,
    drive_grant_id: str | None = None,
    status: str | None = None,
    limit: int | None = None,
    include_all: bool = False,
) -> dict[str, Any]:
    """List HMAC-verified deliveries strictly scoped to the caller principal (unless host-admin ``include_all=True``)."""
    principal, _active = _resolve_delivery_principal(config, host_admin=include_all)
    if principal["principal_type"] == "strict_crs" and task_id is not None:
        bound_tid = principal.get("admitted_task_id")
        if not bound_tid or str(task_id) != str(bound_tid):
            raise GovernanceError(
                "CALLER_TASK_SCOPE_DENIED",
                f"canonical-readonly session bound to task {bound_tid!r} cannot list task {task_id!r}",
            )
    if principal["principal_type"] == "bare_client_session" and task_id is not None:
        raise GovernanceError(
            "CALLER_TASK_SCOPE_DENIED",
            f"un-admitted bare session cannot query task {task_id!r} deliveries; use host-admin --all",
        )

    out: list[dict[str, Any]] = []
    for rec in _list_all_deliveries_unchecked(config):
        if not _delivery_belongs_to_principal(rec, principal, config=config):
            continue
        if task_id is not None and rec.get("task_id") != task_id:
            continue
        if drive_grant_id is not None and rec.get("drive_grant_id") != drive_grant_id:
            continue
        if status is not None and rec.get("status") != status:
            continue
        out.append(rec)
    if limit is not None and limit > 0:
        out = out[-limit:]
    return {
        "ok": True,
        "command": "deliver.list",
        "principal_type": principal["principal_type"],
        "include_all": bool(include_all),
        "deliveries": out,
    }


__all__ = [
    "ARTIFACT_DELIVERY_CONTRACT",
    "DELIVERABLE_TASK_STATES",
    "DELIVERY_PRINCIPAL_TYPES",
    "DELIVERY_SOURCE_MODES",
    "DELIVERY_STATUSES",
    "DRIVE_GRANT_CONTRACT",
    "EXTENDED_SENSITIVE_PATTERNS",
    "EXTERNAL_RECONCILE_CHANNELS",
    "FORBIDDEN_PROTECTED_PATH_SEGMENTS",
    "GOVERNANCE_SCHEMA_VERSION",
    "READINESS_STATUSES",
    "TASK_ADMISSION_CONTRACT",
    "TASK_MODES",
    "TOOL_VERSION",
    "GovernanceConfig",
    "GovernanceError",
    "admit_task",
    "adopt_legacy_artifact",
    "client_compatibility_matrix",
    "continue_task",
    "default_controlled_source_roots",
    "default_governance_root",
    "default_outbox_root",
    "dispatch_pending_deliveries",
    "evaluate_client_mode_support",
    "evaluate_coordination_readiness",
    "evaluate_readiness",
    "execute_delivery",
    "find_matching_active_drive_grant",
    "handoff_task",
    "inspect_delivery",
    "inspect_task",
    "is_protected_or_sensitive_path",
    "list_deliveries",
    "list_drive_grants",
    "list_tasks",
    "load_and_verify_delivery",
    "load_and_verify_drive_grant",
    "load_and_verify_task",
    "reconcile_remote_delivery",
    "recover_delivery",
    "register_drive_grant",
    "request_controlled_delivery",
    "request_delivery_host_dispatch",
    "revoke_drive_grant",
    "scan_bytes_for_sensitive_or_protected_data",
    "status_delivery",
    "submit_task_artifact",
]
