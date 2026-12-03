"""Autonomous Research Job lifecycle, HMAC-signed host policies, and verified Drive delivery.

Contracts implemented (all host-enforced under ``Path.home() / ".local/state/agent-toolchain/research-jobs/v1"``):

  - ``research-policy/v1``: Host-signed authorization policies defining narrow allowed
    input roots, Drive file IDs, Git repos, public domains, verified public intermediate
    CA files, independent Drive destination parent folder IDs + subdir regex, and
    bounded resource/file quotas. Policy administration is restricted to trusted host
    callers outside guarded canonical/research sessions.
  - ``research-job/v1``: Structured research task submission, contract pinning,
    idempotency & revision handling, automatic Drive document retrieval, streaming
    audited input staging (supporting bounded large PDFs and verified public X.509
    certificates while blocking private keys/secrets), automatic independent Drive
    folder creation & Folder ID binding, real in-sandbox environment preflight, single
    isolated AGY execution (``--print``) with bounded continuation & finite retries,
    kernel ``/proc`` liveness-checked crash recovery without privilege escalation, and
    automatic dry-run + upload + Size/MD5 remote readback verification.
"""

from __future__ import annotations

import argparse
import base64
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import time
from typing import Any

from agent_toolchain import __version__, client_adapters
from agent_toolchain import agent_session as ag_sess
from agent_toolchain import research_guard as rguard
from agent_toolchain import research_workspace as rw
from agent_toolchain.research_egress import PROXY_ENV

TOOL_VERSION = __version__
JOB_SCHEMA_VERSION = 1
POLICY_CONTRACT = "research-policy/v1"
JOB_CONTRACT = "research-job/v1"
DISPATCHER_UNIT_MARKER = "# Managed by Agent Toolchain Research Jobs v1\n"
DISPATCHER_PATH_UNIT = "agent-toolchain-research-jobs.path"
DISPATCHER_SERVICE_UNIT = "agent-toolchain-research-jobs.service"
# Host services reach Drive through the installing user's proxy; systemd user units do not
# inherit the terminal environment, so the installer records it explicitly.



def _dispatcher_proxy_environment() -> str:
    return "".join(
        f"Environment={_unit_quote_arg(f'{name}={os.environ[name]}')}\n"
        for name in PROXY_ENV
        if os.environ.get(name)
    )
TERMINAL_DISPATCH_STATES = frozenset(
    {"VERIFIED_DELIVERED", "COMPLETE", "FAILED", "DELIVERY_FAILED", "CANCELLED"}
)

ALLOWED_JOB_CLIENTS = frozenset({"agy", "codex"})
FORBIDDEN_JOB_CLIENTS = frozenset({"qoder-cn"})

JOB_STATES = (
    "SUBMITTED",
    "PREPARING",
    "INPUTS_READY",
    "WORKSPACE_REGISTERED",
    "PREFLIGHT_PASSED",
    "RESEARCHING",
    "RESEARCH_FINISHED",
    "DELIVERING",
    "VERIFIED_DELIVERED",
    "FAILED",
    "DELIVERY_FAILED",
    "CANCELLED",
)

_VALID_POLICY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,79}$")
_VALID_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,79}$")
_VALID_IDEM_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$")
_VALID_JOB_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{3,95}$")
_VALID_SUBDIR_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_VALID_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VALID_DRIVE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_VALID_IMPORT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_VALID_TOOL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_VALID_EXPORT_FMT_RE = re.compile(r"^[a-z0-9,_-]{1,32}$")
_VALID_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/\[\]-]{0,127}$")
_VALID_EFFORT_VALUES = frozenset({"low", "medium", "high", "xhigh", "max"})

MAX_SEGMENTS_CEILING = 12
MAX_RETRIES_CEILING = 5
MAX_SEGMENT_TIMEOUT_SECONDS = 7200
MIN_SEGMENT_TIMEOUT_SECONDS = 30
DEFAULT_SEGMENT_TIMEOUT_SECONDS = 1800
MAX_REQUEST_JSON_BYTES = 512 * 1024

_FORBIDDEN_POLICY_INPUT_SUFFIXES = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".config/rclone",
    ".config/gh",
    ".config/gcloud",
    ".codex",
    ".claude",
    ".grok",
    ".qoder",
    ".qoder-cn",
    ".cursor",
    ".gemini/config",
    ".gemini/antigravity-cli/auth",
    ".local/state/agent-toolchain",
    ".local/state/worktree-controller",
    ".env",
)


class JobError(Exception):
    """Fail-closed error raised by the Research Job subsystem."""

    def __init__(self, code: str, reason: str, *, exit_code: int = 2) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.exit_code = exit_code


def default_jobs_state_root() -> Path:
    return (
        Path.home() / ".local" / "state" / "agent-toolchain" / "research-jobs" / "v1"
    ).resolve(strict=False)


def default_jobs_staging_root() -> Path:
    return (
        Path.home() / ".local" / "share" / "agent-toolchain" / "research-jobs" / "staging"
    ).resolve(strict=False)


@dataclass(frozen=True)
class JobStorageConfig:
    """Internal configuration for Research Jobs (tests inject isolated paths & fakes)."""

    state_root: Path = field(default_factory=default_jobs_state_root)
    staging_root: Path = field(default_factory=default_jobs_staging_root)
    ws_config: rw.StorageConfig = field(default_factory=rw.StorageConfig)
    governance_root: Path | None = None
    session_config: ag_sess.SessionLaunchConfig | None = None
    session_launcher: Callable[..., tuple[int, str, str]] | None = None
    skip_caller_boundary_check_for_test: bool = False
    host_dispatcher_active_check: Callable[[], bool] | None = None
    host_dispatch_wait_timeout_seconds: float = 600.0
    host_dispatch_poll_interval_seconds: float = 0.5

    def resolved_session_config(self) -> ag_sess.SessionLaunchConfig:
        if self.session_config is not None:
            return self.session_config
        return ag_sess.SessionLaunchConfig(storage=self.ws_config)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _zero_human_counters() -> dict[str, int]:
    return {
        "manual_terminal_commands": 0,
        "manual_file_copies": 0,
        "manual_folder_id_fills": 0,
        "manual_session_switches": 0,
        "manual_prompt_pastes": 0,
        "manual_uploads": 0,
    }


def _compute_record_mac(key: bytes, record: dict[str, Any], mac_field: str) -> str:
    unsigned = {k: v for k, v in record.items() if k != mac_field}
    return rw._hmac_hex(key, rw.canonical_json_bytes(unsigned))


def _require_int(value: Any, *, field_name: str, code: str = "INVALID_POLICY") -> int:
    """Strictly parse an integer value while rejecting booleans, floats, and strings."""
    if type(value) is not int:
        raise JobError(code, f"{field_name} must be an integer, got {type(value).__name__}")
    return value


def _get_caller_context(config: JobStorageConfig) -> dict[str, Any]:
    if config.skip_caller_boundary_check_for_test:
        return {"mode": "host", "session_id": None, "task_id": None, "canonical_root": None}
    if os.environ.get("RESEARCH_WORKSPACE_ID") or os.environ.get("RESEARCH_WORKSPACE_MODE"):
        raise JobError(
            "NESTED_JOB_FORBIDDEN",
            "research-workspace job commands cannot be invoked from inside an isolated research sandbox",
        )
    try:
        session = rw.find_matching_ancestor_session(config.ws_config)
    except rw.WorkspaceError as exc:
        raise JobError("SESSION_AUTHORITY_FAILED", exc.reason) from exc
    if session is not None and session.get("session_mode") != "canonical-readonly":
        raise JobError(
            "NESTED_JOB_FORBIDDEN",
            "research-workspace job commands are forbidden inside an active Research Workspace session",
        )
    if session is not None:
        return {
            "mode": "canonical-readonly",
            "session_id": session.get("session_id"),
            "task_id": session.get("task_id"),
            "canonical_root": session.get("canonical_root"),
        }
    return {"mode": "host", "session_id": None, "task_id": None, "canonical_root": None}


def _assert_caller_not_in_research_sandbox(config: JobStorageConfig) -> dict[str, Any]:
    return _get_caller_context(config)


def _assert_caller_authorized_for_job(
    caller: dict[str, Any],
    *,
    policy: dict[str, Any] | None = None,
    task_id: str | None = None,
    action: str = "access",
) -> None:
    caller_tid = caller.get("task_id")
    if caller_tid and task_id and str(caller_tid) != str(task_id):
        raise JobError(
            "CALLER_TASK_SCOPE_DENIED",
            f"canonical-readonly session bound to task {caller_tid!r} cannot {action} job for task {task_id!r}",
        )
    if policy is not None and caller.get("mode") == "canonical-readonly":
        allowed_callers = list(policy.get("allowed_caller_roots") or [])
        if allowed_callers:
            can_root = caller.get("canonical_root")
            if not isinstance(can_root, str) or not can_root:
                raise JobError("POLICY_CALLER_DENIED", "caller session missing canonical_root for policy check")
            can_path = Path(can_root).resolve(strict=False)
            if not _path_is_within_any_root(can_path, allowed_callers):
                raise JobError(
                    "POLICY_CALLER_DENIED",
                    f"canonical-readonly root {can_path} is not authorized by policy {policy['policy_id']!r}",
                )


def _assert_trusted_policy_admin_caller(config: JobStorageConfig, *, allow_agent_ancestor: bool = False) -> None:
    caller = _get_caller_context(config)
    if caller["mode"] != "host":
        raise JobError(
            "POLICY_ADMIN_FORBIDDEN",
            f"policy administration is forbidden inside guarded session mode {caller['mode']!r}",
        )
    if config.skip_caller_boundary_check_for_test:
        return
    from agent_toolchain import artifact_delivery as _ad

    violation = _ad.host_terminal_violation(allow_agent_ancestor=allow_agent_ancestor)
    if violation is not None:
        raise JobError(
            "POLICY_ADMIN_FORBIDDEN",
            f"host-only operation refused: {violation}; run it from your own terminal",
        )


def _ensure_jobs_dirs(config: JobStorageConfig) -> bytes:
    rw._ensure_private_dir(config.state_root, create=True)
    rw._ensure_private_dir(config.state_root / "policies", create=True)
    rw._ensure_private_dir(config.state_root / "jobs", create=True)
    rw._ensure_private_dir(config.state_root / "trusted-ca", create=True)
    return rw.ensure_authority_key(config.state_root)


def _validate_policy_input_root(raw_path: str, config: JobStorageConfig) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise JobError("INVALID_POLICY", "allowed_input_roots entries must be non-empty strings")
    expanded = Path(os.path.expanduser(raw_path.strip()))
    if not expanded.is_absolute() or ".." in expanded.parts:
        raise JobError("INVALID_POLICY", f"allowed_input_roots path must be a clean absolute path: {raw_path!r}")
    try:
        rw._assert_no_symlink_components(expanded)
        lst = expanded.lstat()
    except (OSError, rw.WorkspaceError) as exc:
        reason = exc.reason if isinstance(exc, rw.WorkspaceError) else str(exc)
        raise JobError("INVALID_POLICY", f"allowed_input_roots path unavailable or symlinked: {reason}") from exc
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        raise JobError("INVALID_POLICY", f"allowed_input_roots must be a non-symlink directory: {raw_path!r}")
    if lst.st_uid != os.getuid():
        raise JobError("INVALID_POLICY", f"allowed_input_roots must be owned by current UID: {raw_path!r}")
    resolved = expanded.resolve(strict=True)
    home = Path.home().resolve(strict=False)
    if resolved == Path("/") or resolved == home or home.is_relative_to(resolved):
        raise JobError("INVALID_POLICY", f"overbroad input root refused: {resolved}")
    if resolved == (home / ".gemini").resolve(strict=False) or resolved == (
        home / ".gemini" / "antigravity-cli"
    ).resolve(strict=False):
        raise JobError("INVALID_POLICY", f"overbroad client root refused: {resolved}")
    for sys_prefix in rw.FORBIDDEN_SYSTEM_PREFIXES:
        if resolved == sys_prefix or resolved.is_relative_to(sys_prefix):
            raise JobError("INVALID_POLICY", f"system directory refused in policy input root: {resolved}")
    for sr in (config.state_root.resolve(strict=False), config.ws_config.state_root.resolve(strict=False)):
        if resolved == sr or resolved.is_relative_to(sr) or sr.is_relative_to(resolved):
            raise JobError("INVALID_POLICY", f"state directory refused in policy input root: {resolved}")
    for suffix in _FORBIDDEN_POLICY_INPUT_SUFFIXES:
        forb = (home / suffix).resolve(strict=False)
        if resolved == forb or resolved.is_relative_to(forb) or forb.is_relative_to(resolved):
            raise JobError("INVALID_POLICY", f"sensitive host directory or ancestor refused in policy input root: {resolved}")
    if rw._has_git_checkout_marker(resolved):
        raise JobError(
            "INVALID_POLICY",
            f"raw Git checkout refused in allowed_input_roots (use allowed_git_repos): {resolved}",
        )
    return str(resolved)


def _validate_policy_caller_root(raw_path: str, config: JobStorageConfig) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise JobError("INVALID_POLICY", "allowed_caller_roots entries must be non-empty strings")
    expanded = Path(os.path.expanduser(raw_path.strip()))
    if not expanded.is_absolute() or ".." in expanded.parts:
        raise JobError("INVALID_POLICY", f"allowed_caller_roots path must be clean absolute path: {raw_path!r}")
    try:
        rw._assert_no_symlink_components(expanded)
        resolved = expanded.resolve(strict=True)
    except (OSError, rw.WorkspaceError) as exc:
        reason = exc.reason if isinstance(exc, rw.WorkspaceError) else str(exc)
        raise JobError("INVALID_POLICY", f"allowed_caller_roots path invalid: {reason}") from exc
    if not resolved.is_dir():
        raise JobError("INVALID_POLICY", f"allowed_caller_roots must be an existing directory: {resolved}")
    if rw._is_forbidden_sensitive_host_path(resolved, config.ws_config.state_root):
        raise JobError("INVALID_POLICY", f"sensitive path refused in allowed_caller_roots: {resolved}")
    return str(resolved)


def _validate_policy_git_repo(raw_path: str, config: JobStorageConfig) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise JobError("INVALID_POLICY", "allowed_git_repos entries must be non-empty strings")
    expanded = Path(os.path.expanduser(raw_path.strip()))
    if not expanded.is_absolute():
        raise JobError("INVALID_POLICY", f"allowed_git_repos path must be absolute: {raw_path!r}")
    try:
        resolved = expanded.resolve(strict=True)
    except OSError as exc:
        raise JobError("INVALID_POLICY", f"allowed_git_repos path not found: {raw_path!r}") from exc
    if not resolved.is_dir() or not rw._has_git_checkout_marker(resolved):
        raise JobError("INVALID_POLICY", f"not a Git repository: {resolved}")
    if rw._is_forbidden_sensitive_host_path(resolved, config.ws_config.state_root):
        raise JobError("INVALID_POLICY", f"sensitive path refused in allowed_git_repos: {resolved}")
    return str(resolved)


# ---------------------------------------------------------------------------
# Signed Host Policy Registry (`research-policy/v1`)
# ---------------------------------------------------------------------------


def _policy_path(state_root: Path, policy_id: str) -> Path:
    if not _VALID_POLICY_ID_RE.fullmatch(policy_id):
        raise JobError("INVALID_POLICY_ID", f"invalid policy_id: {policy_id!r}")
    return state_root / "policies" / f"{policy_id}.json"


def _load_and_verify_policy(config: JobStorageConfig, policy_id: str) -> tuple[dict[str, Any], bytes]:
    key = _ensure_jobs_dirs(config)
    ppath = _policy_path(config.state_root, policy_id)
    if not ppath.is_file() or ppath.is_symlink():
        raise JobError("POLICY_NOT_FOUND", f"signed research policy not found: {policy_id!r}")
    try:
        if ppath.lstat().st_size > MAX_REQUEST_JSON_BYTES:
            raise JobError("POLICY_CORRUPT", f"policy exceeds max size: {policy_id!r}")
        record = rw._read_json_safe(
            ppath,
            missing_code="POLICY_NOT_FOUND",
            unsafe_code="POLICY_CORRUPT",
            corrupt_code="POLICY_CORRUPT",
        )
    except (OSError, rw.WorkspaceError) as exc:
        reason = exc.reason if isinstance(exc, rw.WorkspaceError) else str(exc)
        raise JobError("POLICY_CORRUPT", reason) from exc
    if (
        not isinstance(record, dict)
        or record.get("contract") != POLICY_CONTRACT
        or record.get("schema_version") != JOB_SCHEMA_VERSION
        or record.get("policy_id") != policy_id
        or record.get("owner_uid") != os.getuid()
    ):
        raise JobError("POLICY_CORRUPT", f"malformed research policy: {policy_id!r}")
    expected_mac = _compute_record_mac(key, record, "policy_mac")
    actual_mac = str(record.get("policy_mac") or "")
    if not actual_mac or not rw.hmac.compare_digest(expected_mac, actual_mac):
        raise JobError("POLICY_TAMPERED", f"HMAC verification failed for policy {policy_id!r}")
    return record, key


def _seal_trusted_ca_file(config: JobStorageConfig, raw_ca_path: str) -> dict[str, Any]:
    """Validate public CA chain against OS trust store and seal an immutable 0400 copy under state_root."""
    _ensure_jobs_dirs(config)
    try:
        ca_info = rw.validate_trusted_tls_ca_file(
            Path(os.path.expanduser(raw_ca_path.strip())),
            include_pem=True,
        )
    except rw.WorkspaceError as exc:
        raise JobError("INVALID_TLS_CA", exc.reason) from exc
    pem_bytes = str(ca_info.pop("pem_data")).encode("utf-8")
    sha256_hex = hashlib.sha256(pem_bytes).hexdigest()
    ca_dir = config.state_root / "trusted-ca"
    sealed_path = ca_dir / f"{sha256_hex}.pem"
    if sealed_path.exists() or sealed_path.is_symlink():
        try:
            existing_info = rw.validate_trusted_tls_ca_file(sealed_path)
        except rw.WorkspaceError as exc:
            raise JobError("INVALID_TLS_CA", f"existing sealed CA tampered: {exc.reason}") from exc
        if existing_info["sha256"] != sha256_hex:
            raise JobError("INVALID_TLS_CA", f"existing sealed CA digest mismatch: {sealed_path}")
    else:
        tmp_path = ca_dir / f".tmp-{sha256_hex[:12]}-{secrets.token_hex(4)}.pem"
        rw._write_sealed_file(tmp_path, pem_bytes)
        os.replace(tmp_path, sealed_path)
    return {
        "path": str(sealed_path.resolve(strict=True)),
        "origin_path": ca_info["path"],
        "sha256": sha256_hex,
        "bytes": len(pem_bytes),
        "cert_count": int(ca_info["cert_count"]),
    }


def _resolve_policy_drive_grant_effective(
    config: JobStorageConfig,
    policy: dict[str, Any],
    *,
    require_active: bool = True,
) -> dict[str, Any] | None:
    """Resolve effective Drive delivery grant from either Phase-1 ``drive_grant_ref`` or legacy ``drive_parent_grant``."""
    from agent_toolchain import artifact_delivery as _ad

    dgr = policy.get("drive_grant_ref")
    dpg = policy.get("drive_parent_grant")

    if isinstance(dgr, dict):
        gid = str(dgr.get("grant_id") or "").strip()
        if not gid:
            raise JobError("INVALID_POLICY", f"policy {policy.get('policy_id')!r} drive_grant_ref missing grant_id")
        dg_root = dgr.get("governance_root") or (dpg.get("governance_root") if isinstance(dpg, dict) else None)
        groot = (
            Path(str(dg_root))
            if dg_root
            else (config.governance_root or config.ws_config.governance_root or _ad.default_governance_root())
        )
        gcfg = _ad.GovernanceConfig(governance_root=groot, storage=config.ws_config)
        try:
            grec = _ad.load_and_verify_drive_grant(gcfg, gid, require_active=require_active, access="write")
        except _ad.GovernanceError as exc:
            raise JobError(exc.code, exc.reason) from exc
        expected_sha = str(dgr.get("grant_sha256") or "").strip()
        if expected_sha and grec.get("grant_sha256") != expected_sha:
            raise JobError(
                "GRANT_INTEGRITY_VIOLATION",
                f"policy {policy.get('policy_id')!r} drive_grant_ref grant_sha256 mismatch for {gid!r}",
            )
        gbody = grec["grant"]
        if "research-workspace" not in set(gbody.get("allowed_modes") or []):
            raise JobError(
                "MODE_NOT_ALLOWED_BY_GRANT",
                f"linked drive-grant/v1 {gid!r} does not permit 'research-workspace' mode",
            )
        grant_clients = gbody.get("allowed_clients")
        if isinstance(grant_clients, list) and grant_clients:
            pol_clients = {str(c).strip().lower() for c in (policy.get("allowed_clients") or []) if str(c).strip()}
            disallowed = sorted(pol_clients - set(grant_clients))
            if disallowed:
                raise JobError(
                    "CLIENT_NOT_ALLOWED_BY_GRANT",
                    f"policy {policy.get('policy_id')!r} allowed_clients {disallowed!r} not permitted by "
                    f"linked drive-grant/v1 {gid!r} (allowed: {grant_clients})",
                )
        max_file = int(dgr.get("max_file_bytes", gbody.get("max_file_bytes", 0)))
        max_total = int(dgr.get("max_total_bytes", gbody.get("max_total_bytes", 0)))
        if max_file > int(gbody.get("max_file_bytes", 0)) or max_total > int(gbody.get("max_total_bytes", 0)):
            raise JobError(
                "POLICY_EXCEEDS_GRANT_QUOTA",
                f"policy {policy.get('policy_id')!r} byte quota exceeds linked drive-grant/v1 {gid!r}",
            )
        denied_ids = sorted(
            {
                *rw.HARD_DENIED_DRIVE_TOKENS,
                *(str(x).strip() for x in (dgr.get("denied_folder_ids") or []) if str(x).strip()),
            }
        )
        return {
            "remote": str(gbody["remote"]),
            "parent_prefix": str(gbody["allowed_prefix"]),
            "parent_folder_id": str(gbody["target_folder_id"]),
            "allowed_subdir_pattern": str(dgr.get("allowed_subdir_pattern") or ""),
            "denied_folder_ids": denied_ids,
            "max_file_bytes": max_file,
            "max_total_bytes": max_total,
            "quota_scope": str(gbody.get("quota_scope") or _ad.DRIVE_GRANT_QUOTA_SCOPE),
            "drive_grant_id": gid,
            "drive_grant_sha256": str(grec["grant_sha256"]),
            "governance_root": str(groot),
        }

    if isinstance(dpg, dict):
        dg_root = dpg.get("governance_root")
        groot = (
            Path(str(dg_root))
            if dg_root
            else (config.governance_root or config.ws_config.governance_root or _ad.default_governance_root())
        )
        gcfg = _ad.GovernanceConfig(governance_root=groot, storage=config.ws_config)
        if dpg.get("drive_grant_id"):
            try:
                grec = _ad.load_and_verify_drive_grant(gcfg, str(dpg["drive_grant_id"]), require_active=require_active, access="write")
            except _ad.GovernanceError as exc:
                raise JobError(exc.code, exc.reason) from exc
            gbody = grec["grant"]
            if (
                gbody.get("remote") != dpg.get("remote")
                or gbody.get("allowed_prefix") != dpg.get("parent_prefix")
                or gbody.get("target_folder_id") != dpg.get("parent_folder_id")
            ):
                raise JobError(
                    "POLICY_CHANGED_OR_REVOKED",
                    f"linked drive-grant/v1 {dpg['drive_grant_id']!r} disagrees with policy drive_parent_grant",
                )
            if "research-workspace" not in set(gbody.get("allowed_modes") or []):
                raise JobError(
                    "MODE_NOT_ALLOWED_BY_GRANT",
                    f"linked drive-grant/v1 {dpg['drive_grant_id']!r} does not permit 'research-workspace' mode",
                )
            grant_clients = gbody.get("allowed_clients")
            if isinstance(grant_clients, list) and grant_clients:
                pol_clients = {str(c).strip().lower() for c in (policy.get("allowed_clients") or []) if str(c).strip()}
                disallowed = sorted(pol_clients - set(grant_clients))
                if disallowed:
                    raise JobError(
                        "CLIENT_NOT_ALLOWED_BY_GRANT",
                        f"policy {policy.get('policy_id')!r} allowed_clients {disallowed!r} not permitted by "
                        f"linked drive-grant/v1 {dpg['drive_grant_id']!r} (allowed: {grant_clients})",
                    )
            if int(dpg.get("max_file_bytes", 0)) > int(gbody.get("max_file_bytes", 0)) or int(
                dpg.get("max_total_bytes", 0)
            ) > int(gbody.get("max_total_bytes", 0)):
                raise JobError(
                    "POLICY_EXCEEDS_GRANT_QUOTA",
                    f"policy {policy.get('policy_id')!r} byte quota exceeds linked drive-grant/v1 {dpg['drive_grant_id']!r}",
                )
            return {
                **dpg,
                "drive_grant_sha256": str(grec["grant_sha256"]),
            }
        # Phase 0 single-source revocation closure for legacy unlinked policies (e.g. drive_grant_id=null).
        if require_active:
            try:
                _ad._assert_no_revoked_drive_grant_for_target(
                    gcfg,
                    remote=str(dpg.get("remote") or ""),
                    target_folder_id=str(dpg.get("parent_folder_id") or ""),
                    prefix=str(dpg.get("parent_prefix") or ""),
                )
            except _ad.GovernanceError as exc:
                raise JobError(exc.code, exc.reason) from exc
        return dict(dpg)

    return None


def _assert_job_policy_active(config: JobStorageConfig, record: dict[str, Any]) -> dict[str, Any]:
    """Verify the job's pinned research-policy/v1 (and any linked drive-grant/v1 / drive_grant_ref) is still ACTIVE."""
    policy, _pk = _load_and_verify_policy(config, str(record["policy_id"]))
    if policy.get("status") != "ACTIVE" or policy.get("policy_sha256") != record.get("policy_sha256"):
        raise JobError(
            "POLICY_CHANGED_OR_REVOKED",
            f"policy {record['policy_id']!r} was revoked or modified after job submission",
        )
    _resolve_policy_drive_grant_effective(config, policy, require_active=True)
    return policy


def register_policy(config: JobStorageConfig, raw_policy: dict[str, Any]) -> dict[str, Any]:
    """Validate, verify live Drive parent & TLS CAs, HMAC-sign, and persist a host policy."""
    _assert_trusted_policy_admin_caller(config, allow_agent_ancestor=True)
    if not isinstance(raw_policy, dict):
        raise JobError("INVALID_POLICY", "policy payload must be a JSON object")
    policy_id = str(raw_policy.get("policy_id") or "").strip()
    if not _VALID_POLICY_ID_RE.fullmatch(policy_id):
        raise JobError("INVALID_POLICY_ID", f"invalid policy_id: {policy_id!r}")

    key = _ensure_jobs_dirs(config)
    ppath_check = _policy_path(config.state_root, policy_id)
    if ppath_check.exists() or ppath_check.is_symlink():
        raise JobError(
            "POLICY_ALREADY_EXISTS",
            f"policy {policy_id!r} already exists (register a new policy_id instead of overwriting or reviving)",
        )

    clients_raw = raw_policy.get("allowed_clients", ["agy"])
    if not isinstance(clients_raw, list) or not clients_raw:
        raise JobError("INVALID_POLICY", "allowed_clients must be a non-empty list")
    allowed_clients: list[str] = []
    for c in clients_raw:
        cs = str(c).strip()
        if cs in FORBIDDEN_JOB_CLIENTS or cs not in ALLOWED_JOB_CLIENTS:
            raise JobError(
                "CLIENT_FORBIDDEN",
                f"client {cs!r} is not permitted in research-policy/v1 (allowed: {sorted(ALLOWED_JOB_CLIENTS)})",
            )
        if cs not in allowed_clients:
            allowed_clients.append(cs)

    task_id_pat_raw = raw_policy.get("allowed_task_id_pattern")
    allowed_task_id_pattern: str | None = None
    if task_id_pat_raw is not None:
        if not isinstance(task_id_pat_raw, str) or not task_id_pat_raw.strip():
            raise JobError("INVALID_POLICY", "allowed_task_id_pattern must be a non-empty regex string")
        allowed_task_id_pattern = task_id_pat_raw.strip()
        try:
            re.compile(allowed_task_id_pattern)
        except re.error as exc:
            raise JobError("INVALID_POLICY", f"invalid allowed_task_id_pattern regex: {exc}") from exc

    caller_roots_raw = raw_policy.get("allowed_caller_roots", [])
    if not isinstance(caller_roots_raw, list):
        raise JobError("INVALID_POLICY", "allowed_caller_roots must be a list")
    allowed_caller_roots = sorted({_validate_policy_caller_root(p, config) for p in caller_roots_raw})

    input_roots_raw = raw_policy.get("allowed_input_roots", [])
    if not isinstance(input_roots_raw, list):
        raise JobError("INVALID_POLICY", "allowed_input_roots must be a list")
    allowed_input_roots = sorted({_validate_policy_input_root(p, config) for p in input_roots_raw})

    git_repos_raw = raw_policy.get("allowed_git_repos", [])
    if not isinstance(git_repos_raw, list):
        raise JobError("INVALID_POLICY", "allowed_git_repos must be a list")
    allowed_git_repos = sorted({_validate_policy_git_repo(p, config) for p in git_repos_raw})

    drive_ids_raw = raw_policy.get("allowed_drive_file_ids", [])
    if not isinstance(drive_ids_raw, list):
        raise JobError("INVALID_POLICY", "allowed_drive_file_ids must be a list")
    allowed_drive_file_ids: list[str] = []
    for fid in drive_ids_raw:
        fids = str(fid).strip()
        if not _VALID_DRIVE_ID_RE.fullmatch(fids):
            raise JobError("INVALID_POLICY", f"invalid Drive file ID in policy: {fid!r}")
        if fids not in allowed_drive_file_ids:
            allowed_drive_file_ids.append(fids)
    allowed_drive_file_ids.sort()

    domains_raw = raw_policy.get("allowed_domains", [])
    if not isinstance(domains_raw, list):
        raise JobError("INVALID_POLICY", "allowed_domains must be a list")
    try:
        allowed_domains = (
            rw._normalize_domains([str(d) for d in domains_raw], "public-data") if domains_raw else []
        )
    except rw.WorkspaceError as exc:
        raise JobError("INVALID_POLICY", exc.reason) from exc

    ca_raw = raw_policy.get("trusted_tls_ca_paths", [])
    if not isinstance(ca_raw, list):
        raise JobError("INVALID_POLICY", "trusted_tls_ca_paths must be a list")
    verified_cas: list[dict[str, Any]] = []
    seen_ca_shas: set[str] = set()
    for ca_item in ca_raw:
        if not isinstance(ca_item, str) or not ca_item.strip():
            raise JobError("INVALID_POLICY", "trusted_tls_ca_paths entries must be non-empty paths")
        sealed_info = _seal_trusted_ca_file(config, ca_item)
        if sealed_info["sha256"] not in seen_ca_shas:
            seen_ca_shas.add(sealed_info["sha256"])
            verified_cas.append(sealed_info)

    drive_grant_ref_raw = raw_policy.get("drive_grant_ref")
    drive_parent_raw = raw_policy.get("drive_parent_grant")
    drive_grant_ref: dict[str, Any] | None = None
    drive_parent_grant: dict[str, Any] | None = None

    if drive_grant_ref_raw is not None:
        if not isinstance(drive_grant_ref_raw, dict):
            raise JobError("INVALID_POLICY", "drive_grant_ref must be an object")
        from agent_toolchain import artifact_delivery as _ad

        ref_gid = str(drive_grant_ref_raw.get("grant_id") or "").strip()
        if not ref_gid:
            raise JobError("INVALID_POLICY", "drive_grant_ref.grant_id is required")
        gov_root_override = drive_grant_ref_raw.get("governance_root")
        groot = (
            Path(os.path.expanduser(str(gov_root_override))).resolve(strict=False)
            if gov_root_override
            else (config.governance_root or config.ws_config.governance_root or _ad.default_governance_root())
        )
        gcfg = _ad.GovernanceConfig(governance_root=groot, storage=config.ws_config)
        try:
            grec = _ad.load_and_verify_drive_grant(gcfg, ref_gid, require_active=True, access="write")
        except _ad.GovernanceError as exc:
            raise JobError(exc.code, exc.reason) from exc
        gbody = grec["grant"]
        actual_sha = str(grec["grant_sha256"])
        declared_sha = str(drive_grant_ref_raw.get("grant_sha256") or "").strip()
        if declared_sha and declared_sha != actual_sha:
            raise JobError(
                "GRANT_INTEGRITY_VIOLATION",
                f"drive_grant_ref.grant_sha256 disagrees with live drive-grant/v1 {ref_gid!r}",
            )
        if "research-workspace" not in set(gbody.get("allowed_modes") or []):
            raise JobError(
                "MODE_NOT_ALLOWED_BY_GRANT",
                f"referenced drive-grant/v1 {ref_gid!r} does not allow 'research-workspace' mode",
            )
        grant_clients = gbody.get("allowed_clients")
        if isinstance(grant_clients, list) and grant_clients:
            disallowed = sorted(set(allowed_clients) - set(grant_clients))
            if disallowed:
                raise JobError(
                    "CLIENT_NOT_ALLOWED_BY_GRANT",
                    f"policy allowed_clients {disallowed!r} not permitted by referenced drive-grant/v1 {ref_gid!r} "
                    f"(allowed: {grant_clients})",
                )
        subdir_pattern = str(drive_grant_ref_raw.get("allowed_subdir_pattern") or "").strip()
        if not subdir_pattern:
            raise JobError("INVALID_POLICY", "drive_grant_ref.allowed_subdir_pattern is required")
        try:
            re.compile(subdir_pattern)
        except re.error as exc:
            raise JobError("INVALID_POLICY", f"invalid allowed_subdir_pattern regex: {exc}") from exc
        denied_ids_raw = drive_grant_ref_raw.get("denied_folder_ids", [])
        if not isinstance(denied_ids_raw, list):
            raise JobError("INVALID_POLICY", "drive_grant_ref.denied_folder_ids must be a list")
        denied_ids = sorted({*rw.HARD_DENIED_DRIVE_TOKENS, *(str(x).strip() for x in denied_ids_raw if str(x).strip())})
        parent_folder_id = str(gbody["target_folder_id"])
        if parent_folder_id in denied_ids:
            raise JobError("DRIVE_DESTINATION_FORBIDDEN", f"target_folder_id is hard-denied: {parent_folder_id!r}")
        max_dlv_file = _require_int(
            drive_grant_ref_raw.get("max_file_bytes", int(gbody["max_file_bytes"])),
            field_name="drive_grant_ref.max_file_bytes",
        )
        max_dlv_total = _require_int(
            drive_grant_ref_raw.get("max_total_bytes", int(gbody["max_total_bytes"])),
            field_name="drive_grant_ref.max_total_bytes",
        )
        if not (1024 <= max_dlv_file <= rw.HARD_MAX_DELIVERY_FILE_BYTES):
            raise JobError("INVALID_POLICY", f"drive max_file_bytes out of bounds: {max_dlv_file}")
        if not (max_dlv_file <= max_dlv_total <= rw.HARD_MAX_DELIVERY_TOTAL_BYTES):
            raise JobError("INVALID_POLICY", f"drive max_total_bytes out of bounds: {max_dlv_total}")
        if max_dlv_file > int(gbody["max_file_bytes"]) or max_dlv_total > int(gbody["max_total_bytes"]):
            raise JobError(
                "POLICY_EXCEEDS_GRANT_QUOTA",
                f"policy byte limits ({max_dlv_file}/{max_dlv_total}) exceed linked drive-grant/v1 {ref_gid!r} "
                f"({gbody['max_file_bytes']}/{gbody['max_total_bytes']})",
            )
        remote = str(gbody["remote"])
        parent_prefix = str(gbody["allowed_prefix"])
        try:
            live_parent_id = rw._resolve_drive_folder_id(remote, parent_prefix, config.ws_config)
        except rw.WorkspaceError as exc:
            raise JobError("DRIVE_PARENT_UNVERIFIED", exc.reason) from exc
        if live_parent_id != parent_folder_id:
            raise JobError(
                "DRIVE_FOLDER_ID_MISMATCH",
                f"live folder ID for {remote}{parent_prefix} is {live_parent_id!r}, expected {parent_folder_id!r}",
            )
        drive_grant_ref = {
            "grant_id": ref_gid,
            "grant_sha256": actual_sha,
            "governance_root": str(groot),
            "allowed_subdir_pattern": subdir_pattern,
            "denied_folder_ids": denied_ids,
            "max_file_bytes": max_dlv_file,
            "max_total_bytes": max_dlv_total,
        }
        drive_parent_grant = {
            "remote": remote,
            "parent_prefix": parent_prefix,
            "parent_folder_id": parent_folder_id,
            "allowed_subdir_pattern": subdir_pattern,
            "denied_folder_ids": denied_ids,
            "max_file_bytes": max_dlv_file,
            "max_total_bytes": max_dlv_total,
            "drive_grant_id": ref_gid,
            "drive_grant_sha256": actual_sha,
            "governance_root": str(groot),
        }
    elif drive_parent_raw is not None:
        if not isinstance(drive_parent_raw, dict):
            raise JobError("INVALID_POLICY", "drive_parent_grant must be an object")
        remote = str(drive_parent_raw.get("remote") or "").strip()
        parent_prefix = str(drive_parent_raw.get("parent_prefix") or "").strip().strip("/")
        parent_folder_id = str(drive_parent_raw.get("parent_folder_id") or "").strip()
        subdir_pattern = str(drive_parent_raw.get("allowed_subdir_pattern") or "").strip()
        if not remote.endswith(":") or not rw._VALID_REMOTE_RE.fullmatch(remote[:-1]):
            raise JobError("INVALID_POLICY", f"invalid drive_parent_grant.remote: {remote!r}")
        if (
            not parent_prefix
            or any(ch in parent_prefix for ch in ("\x00", "\r", "\n"))
            or any(p in {"", ".", ".."} for p in parent_prefix.split("/"))
        ):
            raise JobError("INVALID_POLICY", f"drive_parent_grant.parent_prefix must be a clean non-root path: {parent_prefix!r}")
        if any(tok in parent_prefix for tok in rw.HARD_DENIED_DRIVE_TOKENS):
            raise JobError("DRIVE_DESTINATION_FORBIDDEN", f"parent_prefix contains hard-denied token: {parent_prefix!r}")
        if not _VALID_DRIVE_ID_RE.fullmatch(parent_folder_id):
            raise JobError("INVALID_POLICY", f"invalid parent_folder_id: {parent_folder_id!r}")
        if not subdir_pattern:
            raise JobError("INVALID_POLICY", "drive_parent_grant.allowed_subdir_pattern is required")
        try:
            re.compile(subdir_pattern)
        except re.error as exc:
            raise JobError("INVALID_POLICY", f"invalid allowed_subdir_pattern regex: {exc}") from exc
        denied_ids_raw = drive_parent_raw.get("denied_folder_ids", [])
        if not isinstance(denied_ids_raw, list):
            raise JobError("INVALID_POLICY", "denied_folder_ids must be a list")
        denied_ids = sorted({*rw.HARD_DENIED_DRIVE_TOKENS, *(str(x).strip() for x in denied_ids_raw if str(x).strip())})
        if parent_folder_id in denied_ids:
            raise JobError("DRIVE_DESTINATION_FORBIDDEN", f"parent_folder_id is hard-denied: {parent_folder_id!r}")
        max_dlv_file = _require_int(
            drive_parent_raw.get("max_file_bytes", rw.DEFAULT_MAX_FILE_BYTES),
            field_name="drive_parent_grant.max_file_bytes",
        )
        max_dlv_total = _require_int(
            drive_parent_raw.get("max_total_bytes", rw.DEFAULT_MAX_TOTAL_BYTES),
            field_name="drive_parent_grant.max_total_bytes",
        )
        if not (1024 <= max_dlv_file <= rw.HARD_MAX_DELIVERY_FILE_BYTES):
            raise JobError("INVALID_POLICY", f"drive max_file_bytes out of bounds: {max_dlv_file}")
        if not (max_dlv_file <= max_dlv_total <= rw.HARD_MAX_DELIVERY_TOTAL_BYTES):
            raise JobError("INVALID_POLICY", f"drive max_total_bytes out of bounds: {max_dlv_total}")

        linked_gid_raw = drive_parent_raw.get("drive_grant_id")
        linked_gid: str | None = None
        linked_gov_root: str | None = None
        from agent_toolchain import artifact_delivery as _ad

        gov_root_override = drive_parent_raw.get("governance_root")
        groot = (
            Path(os.path.expanduser(str(gov_root_override))).resolve(strict=False)
            if gov_root_override
            else (config.governance_root or config.ws_config.governance_root or _ad.default_governance_root())
        )
        gcfg = _ad.GovernanceConfig(governance_root=groot, storage=config.ws_config)
        if linked_gid_raw is not None:
            linked_gid = str(linked_gid_raw).strip()
            try:
                grec = _ad.load_and_verify_drive_grant(gcfg, linked_gid, require_active=True, access="write")
            except _ad.GovernanceError as exc:
                raise JobError(exc.code, exc.reason) from exc
            gbody = grec["grant"]
            if (
                gbody.get("remote") != remote
                or gbody.get("allowed_prefix") != parent_prefix
                or gbody.get("target_folder_id") != parent_folder_id
            ):
                raise JobError(
                    "INVALID_POLICY",
                    f"drive_parent_grant disagrees with referenced drive-grant/v1 {linked_gid!r}",
                )
            if "research-workspace" not in set(gbody.get("allowed_modes") or []):
                raise JobError(
                    "MODE_NOT_ALLOWED_BY_GRANT",
                    f"referenced drive-grant/v1 {linked_gid!r} does not allow 'research-workspace' mode",
                )
            grant_clients = gbody.get("allowed_clients")
            if isinstance(grant_clients, list) and grant_clients:
                disallowed = sorted(set(allowed_clients) - set(grant_clients))
                if disallowed:
                    raise JobError(
                        "CLIENT_NOT_ALLOWED_BY_GRANT",
                        f"policy allowed_clients {disallowed!r} not permitted by referenced drive-grant/v1 "
                        f"{linked_gid!r} (allowed: {grant_clients})",
                    )
            if max_dlv_file > int(gbody.get("max_file_bytes", 0)) or max_dlv_total > int(
                gbody.get("max_total_bytes", 0)
            ):
                raise JobError(
                    "POLICY_EXCEEDS_GRANT_QUOTA",
                    f"policy byte limits ({max_dlv_file}/{max_dlv_total}) exceed linked drive-grant/v1 {linked_gid!r} "
                    f"({gbody.get('max_file_bytes')}/{gbody.get('max_total_bytes')})",
                )
            linked_gov_root = str(groot)
        else:
            try:
                _ad._assert_no_revoked_drive_grant_for_target(
                    gcfg,
                    remote=remote,
                    target_folder_id=parent_folder_id,
                    prefix=parent_prefix,
                )
            except _ad.GovernanceError as exc:
                raise JobError(exc.code, exc.reason) from exc

        # Live verify parent_folder_id matches remote:parent_prefix!
        try:
            live_parent_id = rw._resolve_drive_folder_id(remote, parent_prefix, config.ws_config)
        except rw.WorkspaceError as exc:
            raise JobError("DRIVE_PARENT_UNVERIFIED", exc.reason) from exc
        if live_parent_id != parent_folder_id:
            raise JobError(
                "DRIVE_FOLDER_ID_MISMATCH",
                f"live folder ID for {remote}{parent_prefix} is {live_parent_id!r}, expected {parent_folder_id!r}",
            )
        drive_parent_grant = {
            "remote": remote,
            "parent_prefix": parent_prefix,
            "parent_folder_id": parent_folder_id,
            "allowed_subdir_pattern": subdir_pattern,
            "denied_folder_ids": denied_ids,
            "max_file_bytes": max_dlv_file,
            "max_total_bytes": max_dlv_total,
            "drive_grant_id": linked_gid,
            "governance_root": linked_gov_root,
        }

    q_raw = raw_policy.get("quotas") or {}
    if not isinstance(q_raw, dict):
        raise JobError("INVALID_POLICY", "quotas must be an object")
    ro_max_file = _require_int(q_raw.get("readonly_max_file_bytes", rw.MAX_READONLY_FILE_BYTES), field_name="quotas.readonly_max_file_bytes")
    ro_max_total = _require_int(q_raw.get("readonly_max_total_bytes", rw.MAX_READONLY_TOTAL_BYTES), field_name="quotas.readonly_max_total_bytes")
    egress_max_bytes = _require_int(q_raw.get("egress_max_response_bytes", rw.MAX_READONLY_FILE_BYTES), field_name="quotas.egress_max_response_bytes")
    memory_bytes = _require_int(q_raw.get("memory_bytes", rw.DEFAULT_MEMORY_BYTES), field_name="quotas.memory_bytes")
    max_segments = _require_int(q_raw.get("max_segments", 4), field_name="quotas.max_segments")
    max_retries = _require_int(q_raw.get("max_retries", 2), field_name="quotas.max_retries")
    seg_timeout = _require_int(q_raw.get("segment_timeout_seconds", DEFAULT_SEGMENT_TIMEOUT_SECONDS), field_name="quotas.segment_timeout_seconds")

    if not (1024 * 1024 <= ro_max_file <= rw.HARD_MAX_READONLY_FILE_BYTES):
        raise JobError("INVALID_POLICY", f"readonly_max_file_bytes out of bounds: {ro_max_file}")
    if not (ro_max_file <= ro_max_total <= rw.HARD_MAX_READONLY_TOTAL_BYTES):
        raise JobError("INVALID_POLICY", f"readonly_max_total_bytes out of bounds: {ro_max_total}")
    if not (1024 * 1024 <= egress_max_bytes <= rw.HARD_MAX_EGRESS_RESPONSE_BYTES):
        raise JobError("INVALID_POLICY", f"egress_max_response_bytes out of bounds: {egress_max_bytes}")
    if not (64 * 1024 * 1024 <= memory_bytes <= 8 * 1024**3):
        raise JobError("INVALID_POLICY", f"memory_bytes out of bounds: {memory_bytes}")
    if not (1 <= max_segments <= MAX_SEGMENTS_CEILING):
        raise JobError("INVALID_POLICY", f"max_segments out of bounds: {max_segments}")
    if not (0 <= max_retries <= MAX_RETRIES_CEILING):
        raise JobError("INVALID_POLICY", f"max_retries out of bounds: {max_retries}")
    if not (MIN_SEGMENT_TIMEOUT_SECONDS <= seg_timeout <= MAX_SEGMENT_TIMEOUT_SECONDS):
        raise JobError("INVALID_POLICY", f"segment_timeout_seconds out of bounds: {seg_timeout}")

    quotas = {
        "readonly_max_file_bytes": ro_max_file,
        "readonly_max_total_bytes": ro_max_total,
        "egress_max_response_bytes": egress_max_bytes,
        "memory_bytes": memory_bytes,
        "max_segments": max_segments,
        "max_retries": max_retries,
        "segment_timeout_seconds": seg_timeout,
    }

    now = _now_iso()
    policy_body = {
        "policy_id": policy_id,
        "description": str(raw_policy.get("description") or "").strip()[:300],
        "allowed_clients": allowed_clients,
        "allowed_task_id_pattern": allowed_task_id_pattern,
        "allowed_caller_roots": allowed_caller_roots,
        "allowed_input_roots": allowed_input_roots,
        "allowed_git_repos": allowed_git_repos,
        "allowed_drive_file_ids": allowed_drive_file_ids,
        "allowed_domains": allowed_domains,
        "trusted_tls_ca_files": verified_cas,
        "drive_parent_grant": drive_parent_grant,
        **({"drive_grant_ref": drive_grant_ref} if drive_grant_ref is not None else {}),
        "quotas": quotas,
    }
    policy_sha = hashlib.sha256(rw.canonical_json_bytes(policy_body)).hexdigest()
    record: dict[str, Any] = {
        "schema_version": JOB_SCHEMA_VERSION,
        "contract": POLICY_CONTRACT,
        "tool_version": TOOL_VERSION,
        "policy_id": policy_id,
        "status": "ACTIVE",
        "owner_uid": os.getuid(),
        "created_at": now,
        "updated_at": now,
        "policy_sha256": policy_sha,
        **policy_body,
    }
    record["policy_mac"] = _compute_record_mac(key, record, "policy_mac")

    lock_path = config.state_root / "policies" / "registry.lock"
    audit_path = config.state_root / "policies" / "audit.jsonl"
    with rw._file_lock(lock_path):
        ppath = _policy_path(config.state_root, policy_id)
        if ppath.exists() or ppath.is_symlink():
            raise JobError(
                "POLICY_ALREADY_EXISTS",
                f"policy {policy_id!r} already exists (register a new policy_id instead of overwriting or reviving)",
            )
        rw._atomic_write_json(ppath, record)
        rw._append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": "policy_registered",
                "policy_id": policy_id,
                "policy_sha256": policy_sha,
            },
        )
    return {"ok": True, "command": "policy register", "policy": record}


def inspect_policy(config: JobStorageConfig, policy_id: str) -> dict[str, Any]:
    _assert_caller_not_in_research_sandbox(config)
    record, _key = _load_and_verify_policy(config, policy_id)
    return {"ok": True, "command": "policy inspect", "policy": record}


def list_policies(config: JobStorageConfig) -> dict[str, Any]:
    _assert_caller_not_in_research_sandbox(config)
    _ensure_jobs_dirs(config)
    pdir = config.state_root / "policies"
    policies: list[dict[str, Any]] = []
    for pfile in sorted(pdir.glob("*.json")):
        pid = pfile.stem
        if not _VALID_POLICY_ID_RE.fullmatch(pid):
            continue
        rec, _key = _load_and_verify_policy(config, pid)
        policies.append(
            {
                "policy_id": rec["policy_id"],
                "status": rec["status"],
                "policy_sha256": rec["policy_sha256"],
                "allowed_clients": rec["allowed_clients"],
                "updated_at": rec["updated_at"],
            }
        )
    return {"ok": True, "command": "policy list", "policies": policies}


def revoke_policy(config: JobStorageConfig, policy_id: str, *, reason: str = "") -> dict[str, Any]:
    _assert_trusted_policy_admin_caller(config, allow_agent_ancestor=True)
    lock_path = config.state_root / "policies" / "registry.lock"
    audit_path = config.state_root / "policies" / "audit.jsonl"
    with rw._file_lock(lock_path):
        record, key = _load_and_verify_policy(config, policy_id)
        now = _now_iso()
        record["status"] = "REVOKED"
        record["revoked_reason"] = reason[:200]
        record["updated_at"] = now
        record["policy_mac"] = _compute_record_mac(key, record, "policy_mac")
        rw._atomic_write_json(_policy_path(config.state_root, policy_id), record)
        rw._append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": "policy_revoked",
                "policy_id": policy_id,
                "reason": reason[:200],
            },
        )
    return {"ok": True, "command": "policy revoke", "policy": record}


# ---------------------------------------------------------------------------
# Job Manifest Persistence & Verification (`research-job/v1`)
# ---------------------------------------------------------------------------


def _job_paths(state_root: Path, job_id: str) -> tuple[Path, Path, Path, Path]:
    if not _VALID_JOB_ID_RE.fullmatch(job_id):
        raise JobError("INVALID_JOB_ID", f"invalid job_id: {job_id!r}")
    jdir = state_root / "jobs" / job_id
    return jdir, jdir / "manifest.json", jdir / "audit.jsonl", jdir / "job.lock"


def _sign_and_write_job(manifest_path: Path, record: dict[str, Any], key: bytes) -> None:
    record["record_version"] = int(record.get("record_version", 0)) + 1
    record["updated_at"] = _now_iso()
    record["job_mac"] = _compute_record_mac(key, record, "job_mac")
    rw._atomic_write_json(manifest_path, record)


def _load_and_verify_job(config: JobStorageConfig, job_id: str) -> tuple[dict[str, Any], bytes, Path, Path, Path]:
    key = _ensure_jobs_dirs(config)
    jdir, mpath, apath, lpath = _job_paths(config.state_root, job_id)
    if not jdir.is_dir() or jdir.is_symlink() or not mpath.is_file() or mpath.is_symlink():
        raise JobError("JOB_NOT_FOUND", f"research job not found: {job_id!r}")
    try:
        record = rw._read_json_safe(
            mpath,
            missing_code="JOB_NOT_FOUND",
            unsafe_code="JOB_CORRUPT",
            corrupt_code="JOB_CORRUPT",
        )
    except rw.WorkspaceError as exc:
        raise JobError("JOB_CORRUPT", exc.reason) from exc
    if (
        not isinstance(record, dict)
        or record.get("contract") != JOB_CONTRACT
        or record.get("schema_version") != JOB_SCHEMA_VERSION
        or record.get("job_id") != job_id
        or record.get("owner_uid") != os.getuid()
    ):
        raise JobError("JOB_CORRUPT", f"malformed research job manifest: {job_id!r}")
    expected_mac = _compute_record_mac(key, record, "job_mac")
    actual_mac = str(record.get("job_mac") or "")
    if not actual_mac or not rw.hmac.compare_digest(expected_mac, actual_mac):
        raise JobError("JOB_TAMPERED", f"HMAC verification failed for job {job_id!r}")
    if apath.exists():
        try:
            rw.verify_audit_log(apath, key)
        except rw.WorkspaceError as exc:
            raise JobError("JOB_AUDIT_TAMPERED", exc.reason) from exc
    return record, key, mpath, apath, lpath


# ---------------------------------------------------------------------------
# Request Normalization Against Signed Host Policy
# ---------------------------------------------------------------------------


def _path_is_within_any_root(candidate: Path, roots: list[str]) -> bool:
    for root_str in roots:
        root_path = Path(root_str)
        if candidate == root_path or candidate.is_relative_to(root_path):
            return True
    return False


def _validate_job_request_against_policy(
    raw_req: dict[str, Any],
    policy: dict[str, Any],
    *,
    policy_id_override: str | None = None,
    task_id_override: str | None = None,
    idem_override: str | None = None,
    max_segments_override: int | None = None,
) -> dict[str, Any]:
    if not isinstance(raw_req, dict):
        raise JobError("INVALID_REQUEST", "job request must be a JSON object")
    if policy.get("status") != "ACTIVE":
        raise JobError("POLICY_REVOKED", f"policy {policy['policy_id']!r} is not ACTIVE")

    req_policy_id = str(raw_req.get("policy_id") or policy_id_override or "").strip()
    if req_policy_id != policy["policy_id"]:
        raise JobError("POLICY_MISMATCH", f"request policy_id {req_policy_id!r} != {policy['policy_id']!r}")
    if policy_id_override and raw_req.get("policy_id") and raw_req["policy_id"] != policy_id_override:
        raise JobError("POLICY_MISMATCH", "--policy-id conflicts with request.policy_id")

    task_id = str(task_id_override or raw_req.get("task_id") or "").strip()
    if not _VALID_TASK_ID_RE.fullmatch(task_id):
        raise JobError("INVALID_REQUEST", f"invalid task_id: {task_id!r}")
    if task_id_override and raw_req.get("task_id") and raw_req["task_id"] != task_id_override:
        raise JobError("INVALID_REQUEST", "--task-id conflicts with request.task_id")
    task_id_pat = policy.get("allowed_task_id_pattern")
    if isinstance(task_id_pat, str) and task_id_pat and not re.fullmatch(task_id_pat, task_id):
        raise JobError(
            "POLICY_TASK_DENIED",
            f"task_id {task_id!r} does not match policy allowed_task_id_pattern {task_id_pat!r}",
        )

    idem_key = str(idem_override or raw_req.get("idempotency_key") or task_id).strip()
    if not _VALID_IDEM_KEY_RE.fullmatch(idem_key):
        raise JobError("INVALID_REQUEST", f"invalid idempotency_key: {idem_key!r}")

    client_id = str(raw_req.get("client_id") or "agy").strip()
    if client_id in FORBIDDEN_JOB_CLIENTS or client_id not in set(policy["allowed_clients"]):
        raise JobError(
            "POLICY_CLIENT_DENIED",
            f"client_id {client_id!r} is not authorized by policy {policy['policy_id']!r}",
        )

    network_profile = str(raw_req.get("network_profile") or "offline").strip()
    if network_profile not in rw.NETWORK_PROFILES:
        raise JobError("INVALID_REQUEST", f"unsupported network_profile: {network_profile!r}")

    req_domains_raw = raw_req.get("allowed_domains")
    policy_domains = set(policy.get("allowed_domains") or [])
    if network_profile == "offline":
        if req_domains_raw:
            raise JobError("INVALID_REQUEST", "allowed_domains must be empty when network_profile=offline")
        allowed_domains: list[str] = []
    else:
        raw_list = list(policy_domains) if req_domains_raw is None else req_domains_raw
        if not isinstance(raw_list, list) or not raw_list:
            raise JobError("INVALID_REQUEST", "public-data profile requires non-empty allowed_domains")
        try:
            allowed_domains = rw._normalize_domains([str(d) for d in raw_list], "public-data")
        except rw.WorkspaceError as exc:
            raise JobError("INVALID_REQUEST", exc.reason) from exc
        unauthorized = sorted(set(allowed_domains) - policy_domains)
        if unauthorized:
            raise JobError(
                "POLICY_DOMAIN_DENIED",
                f"domains not authorized by policy {policy['policy_id']!r}: {', '.join(unauthorized)}",
            )

    seen_aliases: set[str] = {"job_contract"}
    allowed_roots: list[str] = list(policy.get("allowed_input_roots") or [])
    local_inputs: list[dict[str, Any]] = []
    for item in raw_req.get("local_inputs") or []:
        if not isinstance(item, dict):
            raise JobError("INVALID_REQUEST", "local_inputs entries must be objects")
        alias = str(item.get("alias") or "").strip()
        if not _VALID_ALIAS_RE.fullmatch(alias) or alias in seen_aliases:
            raise JobError("INVALID_REQUEST", f"invalid or duplicate input alias: {alias!r}")
        seen_aliases.add(alias)
        kind = str(item.get("kind") or "dir").strip()
        if kind not in {"dir", "file"}:
            raise JobError("INVALID_REQUEST", f"invalid local_inputs kind: {kind!r}")
        raw_p = str(item.get("path") or "").strip()
        expanded = Path(os.path.expanduser(raw_p))
        if not raw_p or not expanded.is_absolute() or ".." in expanded.parts:
            raise JobError("INVALID_REQUEST", f"local_inputs path must be clean absolute path: {raw_p!r}")
        # Lexical containment check BEFORE touching filesystem (prevents host path-existence probing).
        lex_path = Path(os.path.normpath(str(expanded)))
        if not _path_is_within_any_root(lex_path, allowed_roots):
            raise JobError(
                "POLICY_INPUT_DENIED",
                f"local input {lex_path} is outside policy allowed_input_roots",
            )
        try:
            lst = expanded.lstat()
        except OSError as exc:
            if item.get("required", True):
                raise JobError("JOB_REQUIRED_INPUT_MISSING", f"required local input missing: {raw_p!r}") from exc
            continue
        if stat.S_ISLNK(lst.st_mode):
            raise JobError("POLICY_INPUT_DENIED", f"symlink local input refused: {raw_p!r}")
        try:
            rw._assert_no_symlink_components(expanded)
            resolved = expanded.resolve(strict=True)
        except (OSError, rw.WorkspaceError) as exc:
            reason = exc.reason if isinstance(exc, rw.WorkspaceError) else str(exc)
            raise JobError("POLICY_INPUT_DENIED", reason) from exc
        if not _path_is_within_any_root(resolved, allowed_roots):
            raise JobError(
                "POLICY_INPUT_DENIED",
                f"local input {resolved} is outside policy allowed_input_roots",
            )
        if kind == "dir" and not resolved.is_dir():
            raise JobError("INVALID_REQUEST", f"expected directory for local input {alias!r}: {resolved}")
        if kind == "file" and not resolved.is_file():
            raise JobError("INVALID_REQUEST", f"expected regular file for local input {alias!r}: {resolved}")
        local_inputs.append(
            {
                "alias": alias,
                "kind": kind,
                "path": str(resolved),
                "required": bool(item.get("required", True)),
            }
        )

    allowed_drive_ids = set(policy.get("allowed_drive_file_ids") or [])
    drive_inputs: list[dict[str, Any]] = []
    drive_aliases_seen: set[str] = set()
    drive_alias_files: set[tuple[str, str]] = set()
    for item in raw_req.get("drive_inputs") or []:
        if not isinstance(item, dict):
            raise JobError("INVALID_REQUEST", "drive_inputs entries must be objects")
        alias = str(item.get("alias") or "drive_docs").strip()
        if not _VALID_ALIAS_RE.fullmatch(alias) or alias in seen_aliases:
            raise JobError("INVALID_REQUEST", f"invalid or conflicting drive input alias: {alias!r}")
        file_id = str(item.get("file_id") or "").strip()
        if not _VALID_DRIVE_ID_RE.fullmatch(file_id):
            raise JobError("INVALID_REQUEST", f"invalid drive file_id: {file_id!r}")
        if file_id not in allowed_drive_ids:
            raise JobError(
                "POLICY_DRIVE_INPUT_DENIED",
                f"drive file_id {file_id!r} is not authorized by policy {policy['policy_id']!r}",
            )
        filename = str(item.get("filename") or "").strip()
        if not filename or "/" in filename or "\\" in filename or filename in {".", ".."} or "\x00" in filename:
            raise JobError("INVALID_REQUEST", f"invalid drive input filename: {filename!r}")
        if (alias, filename) in drive_alias_files:
            raise JobError("INVALID_REQUEST", f"duplicate drive input target: {alias}/{filename}")
        drive_alias_files.add((alias, filename))
        drive_aliases_seen.add(alias)
        remote = str(item.get("remote") or "gdrive:").strip()
        if not remote.endswith(":") or not rw._VALID_REMOTE_RE.fullmatch(remote[:-1]):
            raise JobError("INVALID_REQUEST", f"invalid drive input remote: {remote!r}")
        export_formats = item.get("export_formats")
        if export_formats is not None:
            export_formats = str(export_formats).strip()
            if not _VALID_EXPORT_FMT_RE.fullmatch(export_formats):
                raise JobError("INVALID_REQUEST", f"invalid export_formats: {export_formats!r}")
        drive_inputs.append(
            {
                "alias": alias,
                "file_id": file_id,
                "filename": filename,
                "remote": remote,
                "export_formats": export_formats,
                "required": bool(item.get("required", True)),
            }
        )

    allowed_git_repos = set(policy.get("allowed_git_repos") or [])
    git_exports: list[dict[str, Any]] = []
    for item in raw_req.get("git_exports") or []:
        if not isinstance(item, dict):
            raise JobError("INVALID_REQUEST", "git_exports entries must be objects")
        alias = str(item.get("alias") or "").strip()
        if not _VALID_ALIAS_RE.fullmatch(alias) or alias in seen_aliases or alias in drive_aliases_seen:
            raise JobError("INVALID_REQUEST", f"invalid or duplicate git_export alias: {alias!r}")
        seen_aliases.add(alias)
        repo_raw = str(item.get("repo") or "").strip()
        repo_exp = Path(os.path.expanduser(repo_raw))
        if not repo_raw or not repo_exp.is_absolute() or ".." in repo_exp.parts:
            raise JobError("INVALID_REQUEST", f"git_exports repo must be a clean absolute path: {repo_raw!r}")
        repo_lex = str(Path(os.path.normpath(str(repo_exp))))
        if repo_lex not in allowed_git_repos:
            raise JobError(
                "POLICY_GIT_REPO_DENIED",
                f"git repo {repo_lex} is not authorized by policy {policy['policy_id']!r}",
            )
        try:
            repo_resolved = str(repo_exp.resolve(strict=True))
        except OSError as exc:
            raise JobError("POLICY_GIT_REPO_DENIED", f"git repo unavailable: {repo_lex}") from exc
        if repo_resolved not in allowed_git_repos:
            raise JobError(
                "POLICY_GIT_REPO_DENIED",
                f"git repo {repo_resolved} is not authorized by policy {policy['policy_id']!r}",
            )
        ref = str(item.get("ref") or "HEAD").strip()
        if not ref or any(ch in ref for ch in ("\x00", "\r", "\n", " ")):
            raise JobError("INVALID_REQUEST", f"invalid git ref: {ref!r}")
        subpath = str(item.get("subpath") or "").strip().strip("/")
        if subpath and (
            any(ch in subpath for ch in ("\x00", "\r", "\n"))
            or any(p in {"", ".", "..", ".git"} for p in subpath.split("/"))
        ):
            raise JobError("INVALID_REQUEST", f"invalid git_exports subpath: {subpath!r}")
        git_exports.append(
            {
                "alias": alias,
                "repo": repo_resolved,
                "ref": ref,
                "subpath": subpath,
                "required": bool(item.get("required", True)),
            }
        )

    drive_delivery_raw = raw_req.get("drive_delivery")
    drive_delivery: dict[str, Any] | None = None
    if drive_delivery_raw is not None:
        if not isinstance(drive_delivery_raw, dict):
            raise JobError("INVALID_REQUEST", "drive_delivery must be an object")
        # Never accept arbitrary URLs, prefixes, or Folder IDs from agent requests!
        forbidden_dlv_keys = set(drive_delivery_raw.keys()) - {"subdir_name", "source"}
        if forbidden_dlv_keys:
            raise JobError(
                "POLICY_DRIVE_DEST_DENIED",
                f"drive_delivery may only specify subdir_name/source (forbidden fields: {sorted(forbidden_dlv_keys)})",
            )
        parent_grant = policy.get("drive_parent_grant") or policy.get("drive_grant_ref")
        if not isinstance(parent_grant, dict):
            raise JobError(
                "POLICY_DRIVE_DEST_DENIED",
                f"policy {policy['policy_id']!r} does not authorize Drive delivery",
            )
        subdir_name = str(drive_delivery_raw.get("subdir_name") or "").strip()
        if not _VALID_SUBDIR_NAME_RE.fullmatch(subdir_name) or ".." in subdir_name:
            raise JobError("INVALID_REQUEST", f"invalid drive_delivery.subdir_name: {subdir_name!r}")
        if not re.fullmatch(parent_grant["allowed_subdir_pattern"], subdir_name):
            raise JobError(
                "POLICY_DRIVE_DEST_DENIED",
                f"subdir_name {subdir_name!r} does not match policy pattern {parent_grant['allowed_subdir_pattern']!r}",
            )
        source_rel = str(drive_delivery_raw.get("source") or "deliverables").strip().strip("/")
        if not source_rel or any(p in {"", ".", ".."} for p in source_rel.split("/")):
            raise JobError("INVALID_REQUEST", f"invalid drive_delivery.source: {source_rel!r}")
        drive_delivery = {"subdir_name": subdir_name, "source": source_rel}

    prompt_raw = raw_req.get("prompt")
    if not isinstance(prompt_raw, dict):
        raise JobError("INVALID_REQUEST", "request.prompt object is required")
    title = str(prompt_raw.get("title") or task_id).strip()[:200]
    brief_md = str(prompt_raw.get("brief_markdown") or "").strip()
    if not brief_md:
        raise JobError("INVALID_REQUEST", "request.prompt.brief_markdown must be non-empty")
    deliverables_dir = str(
        prompt_raw.get("deliverables_dir")
        or (drive_delivery["source"] if drive_delivery else "deliverables")
    ).strip().strip("/")
    if not deliverables_dir or any(p in {"", ".", ".."} for p in deliverables_dir.split("/")):
        raise JobError("INVALID_REQUEST", f"invalid deliverables_dir: {deliverables_dir!r}")
    model = prompt_raw.get("model")
    if model is not None:
        model = str(model).strip()
        if not _VALID_MODEL_RE.fullmatch(model):
            raise JobError("INVALID_REQUEST", f"invalid model: {model!r}")
    effort = prompt_raw.get("effort")
    if effort is not None:
        effort = str(effort).strip()
        if effort not in _VALID_EFFORT_VALUES:
            raise JobError("INVALID_REQUEST", f"invalid effort: {effort!r}")

    pq = policy["quotas"]
    rq = raw_req.get("quotas") or {}
    if not isinstance(rq, dict):
        raise JobError("INVALID_REQUEST", "request.quotas must be an object")

    def _bound_int(name: str, default_val: int, ceiling: int, minimum: int = 1) -> int:
        val = _require_int(rq.get(name, default_val), field_name=f"quotas.{name}", code="INVALID_REQUEST")
        if val < minimum or val > ceiling:
            raise JobError("POLICY_QUOTA_EXCEEDED", f"quota {name}={val} exceeds policy ceiling {ceiling}")
        return val

    max_segments = (
        _require_int(max_segments_override, field_name="max_segments", code="INVALID_REQUEST")
        if max_segments_override is not None
        else _require_int(rq.get("max_segments", pq["max_segments"]), field_name="quotas.max_segments", code="INVALID_REQUEST")
    )
    if max_segments < 1 or max_segments > int(pq["max_segments"]):
        raise JobError(
            "POLICY_QUOTA_EXCEEDED",
            f"max_segments={max_segments} exceeds policy ceiling {pq['max_segments']}",
        )
    seg_timeout = _require_int(
        prompt_raw.get("segment_timeout_seconds", rq.get("segment_timeout_seconds", pq["segment_timeout_seconds"])),
        field_name="segment_timeout_seconds",
        code="INVALID_REQUEST",
    )
    if seg_timeout < MIN_SEGMENT_TIMEOUT_SECONDS or seg_timeout > int(pq["segment_timeout_seconds"]):
        raise JobError(
            "POLICY_QUOTA_EXCEEDED",
            f"segment_timeout_seconds={seg_timeout} exceeds policy ceiling {pq['segment_timeout_seconds']}",
        )

    quotas = {
        "readonly_max_file_bytes": _bound_int(
            "readonly_max_file_bytes", int(pq["readonly_max_file_bytes"]), int(pq["readonly_max_file_bytes"]), 1024
        ),
        "readonly_max_total_bytes": _bound_int(
            "readonly_max_total_bytes", int(pq["readonly_max_total_bytes"]), int(pq["readonly_max_total_bytes"]), 1024
        ),
        "egress_max_response_bytes": _bound_int(
            "egress_max_response_bytes",
            int(pq["egress_max_response_bytes"]),
            int(pq["egress_max_response_bytes"]),
            1024,
        ),
        "memory_bytes": _bound_int(
            "memory_bytes", int(pq["memory_bytes"]), int(pq["memory_bytes"]), 64 * 1024 * 1024
        ),
        "max_segments": max_segments,
        "max_retries": _bound_int("max_retries", int(pq["max_retries"]), int(pq["max_retries"]), 0),
        "segment_timeout_seconds": seg_timeout,
    }

    preflight_raw = raw_req.get("preflight") or {}
    if not isinstance(preflight_raw, dict):
        raise JobError("INVALID_REQUEST", "request.preflight must be an object")
    py_imports: list[str] = []
    for mod in preflight_raw.get("python_imports") or []:
        ms = str(mod).strip()
        if not _VALID_IMPORT_RE.fullmatch(ms):
            raise JobError("INVALID_REQUEST", f"invalid preflight python import: {mod!r}")
        py_imports.append(ms)
    cli_tools: list[str] = []
    for tool in preflight_raw.get("cli_tools") or []:
        ts = str(tool).strip()
        if not _VALID_TOOL_RE.fullmatch(ts):
            raise JobError("INVALID_REQUEST", f"invalid preflight cli tool: {tool!r}")
        cli_tools.append(ts)
    pdf_probe = preflight_raw.get("pdf_probe_relpath")
    if pdf_probe is not None:
        pdf_probe = str(pdf_probe).strip().lstrip("/")
        if not pdf_probe or any(p in {"", ".", ".."} for p in pdf_probe.split("/")):
            raise JobError("INVALID_REQUEST", f"invalid preflight pdf_probe_relpath: {pdf_probe!r}")
    http_probes: list[dict[str, Any]] = []
    for pr in preflight_raw.get("http_probes") or []:
        if not isinstance(pr, dict) or not isinstance(pr.get("url"), str) or not pr["url"].strip():
            raise JobError("INVALID_REQUEST", "preflight http_probes entries must have a non-empty url")
        http_probes.append(
            {
                "name": str(pr.get("name") or pr["url"])[:120],
                "url": pr["url"].strip(),
                "method": str(pr.get("method") or "GET").upper(),
                "referer": pr.get("referer"),
                "body": pr.get("body"),
                "content_type": pr.get("content_type"),
                "required": bool(pr.get("required", True)),
            }
        )

    return {
        "task_id": task_id,
        "policy_id": policy["policy_id"],
        "policy_sha256": policy["policy_sha256"],
        "idempotency_key": idem_key,
        "client_id": client_id,
        "network_profile": network_profile,
        "allowed_domains": allowed_domains,
        "local_inputs": local_inputs,
        "drive_inputs": drive_inputs,
        "git_exports": git_exports,
        "drive_delivery": drive_delivery,
        "prompt": {
            "title": title,
            "brief_markdown": brief_md,
            "deliverables_dir": deliverables_dir,
            "model": model,
            "effort": effort,
        },
        "preflight": {
            "python_imports": py_imports,
            "cli_tools": cli_tools,
            "pdf_probe_relpath": pdf_probe,
            "http_probes": http_probes,
        },
        "quotas": quotas,
    }


# ---------------------------------------------------------------------------
# Submit (Idempotent + Revisioned)
# ---------------------------------------------------------------------------


def submit_job(
    config: JobStorageConfig,
    raw_request: dict[str, Any],
    *,
    policy_id: str | None = None,
    task_id: str | None = None,
    idempotency_key: str | None = None,
    max_segments: int | None = None,
) -> dict[str, Any]:
    """Validate against signed host policy, pin contract, and create or reuse a job."""
    caller = _get_caller_context(config)
    effective_policy_id = str(policy_id or (raw_request.get("policy_id") if isinstance(raw_request, dict) else "") or "").strip()
    if not effective_policy_id:
        raise JobError("MISSING_POLICY_ID", "policy_id is required in request or --policy-id")
    policy, _pkey = _load_and_verify_policy(config, effective_policy_id)
    if policy.get("status") != "ACTIVE":
        raise JobError("POLICY_REVOKED", f"policy {effective_policy_id!r} is not ACTIVE")
    # Also verify any linked drive-grant/v1 is still active before accepting submission.
    _assert_job_policy_active(
        config,
        {"policy_id": policy["policy_id"], "policy_sha256": policy["policy_sha256"]},
    )
    normalized = _validate_job_request_against_policy(
        raw_request,
        policy,
        policy_id_override=policy_id,
        task_id_override=task_id,
        idem_override=idempotency_key,
        max_segments_override=max_segments,
    )
    _assert_caller_authorized_for_job(caller, policy=policy, task_id=normalized["task_id"], action="submit")
    contract_sha = hashlib.sha256(rw.canonical_json_bytes(normalized)).hexdigest()

    key = _ensure_jobs_dirs(config)
    reg_lock = config.state_root / "jobs" / "registry.lock"
    with rw._file_lock(reg_lock):
        jobs_root = config.state_root / "jobs"
        max_rev = 0
        latest_matching: dict[str, Any] | None = None
        for child in sorted(jobs_root.iterdir()):
            if not child.is_dir() or child.is_symlink() or not (child / "manifest.json").is_file():
                continue
            try:
                existing, _k, _mp, _ap, _lp = _load_and_verify_job(config, child.name)
            except JobError as exc:
                if exc.code in {"JOB_TAMPERED", "JOB_AUDIT_TAMPERED"}:
                    raise
                continue
            if (
                existing.get("task_id") == normalized["task_id"]
                and existing.get("idempotency_key") == normalized["idempotency_key"]
            ):
                rev = int(existing.get("revision", 1))
                if rev > max_rev:
                    max_rev = rev
                    latest_matching = existing

        # Idempotency applies ONLY to the latest revision (prevents resurrecting superseded older revisions).
        if (
            latest_matching is not None
            and latest_matching.get("contract_sha256") == contract_sha
            and latest_matching.get("state") != "CANCELLED"
        ):
            return {
                "ok": True,
                "command": "job submit",
                "idempotent_reused": True,
                "job": latest_matching,
            }

        superseded_id = str(latest_matching["job_id"]) if latest_matching is not None else None
        revision = max_rev + 1
        slug = re.sub(r"[^a-z0-9]+", "-", normalized["task_id"].lower()).strip("-")[:32] or "job"
        job_id = f"rj-{slug}-r{revision}-{secrets.token_hex(4)}"
        jdir, mpath, apath, _lpath = _job_paths(config.state_root, job_id)
        rw._ensure_private_dir(jdir, create=True)
        rw._ensure_private_dir(jdir / "segments", create=True)
        now = _now_iso()
        eff_dpg = _resolve_policy_drive_grant_effective(config, policy, require_active=False)
        corr_dg_ref: dict[str, Any] | None = None
        if isinstance(eff_dpg, dict):
            corr_dg_ref = {
                "grant_id": eff_dpg.get("drive_grant_id"),
                "grant_sha256": eff_dpg.get("drive_grant_sha256"),
                "target_folder_id": eff_dpg.get("parent_folder_id"),
            }
        record: dict[str, Any] = {
            "schema_version": JOB_SCHEMA_VERSION,
            "contract": JOB_CONTRACT,
            "tool_version": TOOL_VERSION,
            "record_version": 0,
            "job_id": job_id,
            "task_id": normalized["task_id"],
            "policy_id": normalized["policy_id"],
            "policy_sha256": normalized["policy_sha256"],
            "idempotency_key": normalized["idempotency_key"],
            "revision": revision,
            "superseded_job_id": superseded_id,
            "contract_sha256": contract_sha,
            "state": "SUBMITTED",
            "created_at": now,
            "updated_at": now,
            "owner_uid": os.getuid(),
            "correlation_refs": {
                "wc_ref": None,
                "drive_grant_ref": corr_dg_ref,
            },
            "request": normalized,
            "active_orchestrator": None,
            "workspace_id": None,
            "workspace_grant_sha256": None,
            "drive_target": None,
            "input_manifest": None,
            "preflight_report": None,
            "segments": [],
            "retry_count": 0,
            "research_outcome": None,
            "job_result": None,
            "delivery_status": None,
            "dry_run_receipt": None,
            "delivery_receipt": None,
            "last_error": None,
            "human_intervention_counters": _zero_human_counters(),
        }
        _sign_and_write_job(mpath, record, key)
        rw._append_audit_chained(
            apath,
            key,
            {
                "at": now,
                "event": "job_submitted",
                "job_id": job_id,
                "task_id": normalized["task_id"],
                "policy_id": normalized["policy_id"],
                "policy_sha256": normalized["policy_sha256"],
                "contract_sha256": contract_sha,
                "revision": revision,
            },
        )
    return {"ok": True, "command": "job submit", "idempotent_reused": False, "job": record}


# ---------------------------------------------------------------------------
# Preparation Helpers (Drive Fetch, Audited Streaming Staging, Drive Folder Create)
# ---------------------------------------------------------------------------


def _run_rclone_job(args: list[str], ws_config: rw.StorageConfig, *, timeout: float = 120.0) -> tuple[int, str, str]:
    if ws_config.rclone_runner is not None:
        return ws_config.rclone_runner(args)
    try:
        rclone_exe = rw._rclone_bin(ws_config)
        proc = subprocess.run(
            [rclone_exe, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (rw.WorkspaceError, subprocess.TimeoutExpired, OSError) as exc:
        reason = exc.reason if isinstance(exc, rw.WorkspaceError) else str(exc)
        raise JobError("RCLONE_EXEC_FAILED", f"rclone execution failed: {reason}") from exc
    return proc.returncode, proc.stdout, proc.stderr


def _fetch_drive_input_file(
    item: dict[str, Any],
    dest_file: Path,
    ws_config: rw.StorageConfig,
    *,
    max_file_bytes: int,
    skip_shortcuts: bool = False,
) -> dict[str, Any]:
    dest_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    cmd = ["backend", "copyid", item["remote"]]
    if item.get("export_formats"):
        cmd.extend(["--drive-export-formats", str(item["export_formats"])])
    if skip_shortcuts:
        cmd.append("--drive-skip-shortcuts")
    cmd.extend(["--max-transfer", f"{max_file_bytes + 1}B", "--cutoff-mode", "hard",
                "--", item["file_id"], str(dest_file)])
    rc, _out, err = _run_rclone_job(cmd, ws_config)
    if rc == 8:  # rclone's max-transfer exit status, including unknown-size native exports.
        dest_file.unlink(missing_ok=True)
        raise JobError("READONLY_INPUT_TOO_LARGE", f"Drive file exceeds {max_file_bytes} bytes")
    if rc != 0 or not dest_file.is_file() or dest_file.is_symlink():
        with suppress(OSError):
            dest_file.unlink(missing_ok=True)
        raise JobError(
            "DRIVE_INPUT_FETCH_FAILED",
            f"failed to fetch Drive file_id={item['file_id']} ({item['filename']}): {err.strip()[:240]}",
        )
    st = dest_file.lstat()
    if st.st_size <= 0:
        dest_file.unlink(missing_ok=True)
        raise JobError("DRIVE_INPUT_FETCH_FAILED", f"fetched Drive file is empty: {item['filename']}")
    if st.st_size > max_file_bytes:
        dest_file.unlink(missing_ok=True)
        raise JobError(
            "READONLY_INPUT_TOO_LARGE",
            f"fetched Drive file exceeds max_file_bytes ({st.st_size} > {max_file_bytes}): {item['filename']}",
        )
    # Stream-scan & hash fetched file.
    tmp_verified = dest_file.with_name(f".verified-{secrets.token_hex(4)}-{dest_file.name}")
    fd = os.open(dest_file, os.O_RDONLY | rw._O_NOFOLLOW | os.O_NONBLOCK | rw._O_CLOEXEC)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.getuid() or fst.st_nlink > 1:
            raise JobError("DRIVE_INPUT_FETCH_FAILED", f"fetched Drive file unsafe: {item['filename']}")
        size, sha256_hex, md5_hex, cert_class = rw._stream_copy_hash_and_scan(
            fd,
            tmp_verified,
            max_file_bytes=max_file_bytes,
            label=f"drive-input:{item['alias']}/{item['filename']}",
            is_pem=dest_file.name.lower().endswith(".pem"),
            seal_mode=0o600,
        )
    except rw.WorkspaceError as exc:
        tmp_verified.unlink(missing_ok=True)
        dest_file.unlink(missing_ok=True)
        raise JobError(exc.code, exc.reason) from exc
    except JobError:
        tmp_verified.unlink(missing_ok=True)
        dest_file.unlink(missing_ok=True)
        raise
    finally:
        os.close(fd)
    os.replace(tmp_verified, dest_file)
    return {
        "kind": "drive-file",
        "alias": item["alias"],
        "file_id": item["file_id"],
        "filename": item["filename"],
        "remote": item["remote"],
        "export_formats": item.get("export_formats"),
        "bytes": size,
        "sha256": sha256_hex,
        "md5": md5_hex,
        "classification": cert_class,
        "sandbox_path": f"/work/readonly/{item['alias']}/{item['filename']}",
    }


def _stage_local_input_tree(
    item: dict[str, Any],
    dest_root: Path,
    *,
    allowed_roots: list[str],
    max_file_bytes: int,
    max_total_bytes: int,
    running_total: list[int],
    running_files: list[int],
) -> dict[str, Any]:
    src_path = Path(item["path"])
    try:
        rw._assert_no_symlink_components(src_path)
        src_resolved = src_path.resolve(strict=True)
    except (OSError, rw.WorkspaceError) as exc:
        reason = exc.reason if isinstance(exc, rw.WorkspaceError) else str(exc)
        raise JobError("POLICY_INPUT_DENIED", f"local input unavailable or symlinked at staging: {reason}") from exc
    if not _path_is_within_any_root(src_resolved, allowed_roots):
        raise JobError("POLICY_INPUT_DENIED", f"local input {src_resolved} escaped policy allowed_input_roots")
    alias = item["alias"]
    public_certs: list[str] = []
    file_count = 0
    total_bytes = 0

    if item["kind"] == "file":
        lst = src_path.lstat()
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or lst.st_nlink > 1:
            raise JobError("READONLY_UNSAFE_ENTRY", f"unsafe local input file: {src_path}")
        if lst.st_uid != os.getuid():
            raise JobError("READONLY_UNSAFE_ENTRY", f"local input file UID mismatch: {src_path}")
        if rw._is_sensitive_filename(src_path.name) and not src_path.name.lower().endswith(".pem"):
            raise JobError("SENSITIVE_CONTENT_BLOCKED", f"sensitive filename refused: {src_path.name}")
        dest_dir = dest_root / alias
        dest_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        dest_file = dest_dir / src_path.name
        fd = os.open(src_path, os.O_RDONLY | rw._O_NOFOLLOW | os.O_NONBLOCK | rw._O_CLOEXEC)
        try:
            fst = os.fstat(fd)
            if (
                not stat.S_ISREG(fst.st_mode)
                or fst.st_uid != os.getuid()
                or fst.st_nlink > 1
                or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino)
            ):
                raise JobError("READONLY_UNSAFE_ENTRY", f"local input file identity changed: {src_path}")
            size, sha256_hex, _md5, cert_class = rw._stream_copy_hash_and_scan(
                fd,
                dest_file,
                max_file_bytes=max_file_bytes,
                label=f"local-input:{alias}/{src_path.name}",
                is_pem=src_path.name.lower().endswith(".pem"),
                seal_mode=0o600,
            )
        except rw.WorkspaceError as exc:
            raise JobError(exc.code, exc.reason) from exc
        finally:
            os.close(fd)
        running_total[0] += size
        running_files[0] += 1
        if running_files[0] > rw.MAX_READONLY_FILES or running_total[0] > max_total_bytes:
            raise JobError("READONLY_INPUT_TOO_LARGE", "staged local inputs exceeded readonly quotas")
        if cert_class:
            public_certs.append(src_path.name)
        return {
            "kind": "local-file",
            "alias": alias,
            "source_path": str(src_path),
            "file_count": 1,
            "total_bytes": size,
            "sha256": sha256_hex,
            "public_x509_certificates": public_certs,
            "sandbox_path": f"/work/readonly/{alias}/{src_path.name}",
        }

    # Directory walk (strict O_NOFOLLOW, zero symlinks/hardlinks/.git, streaming secret scan).
    dest_dir = dest_root / alias
    dest_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    src_root_fd = os.open(src_path, os.O_RDONLY | os.O_DIRECTORY | rw._O_NOFOLLOW | rw._O_CLOEXEC)
    try:
        root_st = os.fstat(src_root_fd)
        if root_st.st_uid != os.getuid():
            raise JobError("READONLY_UNSAFE_ENTRY", f"local input directory UID mismatch: {src_path}")

        def _walk(cur_fd: int, rel_prefix: Path) -> None:
            nonlocal file_count, total_bytes
            for name in sorted(os.listdir(cur_fd)):
                if name == ".git":
                    raise JobError("RAW_GIT_REPO_MOUNT_REFUSED", f"nested .git refused: {rel_prefix / name}")
                is_pem = name.lower().endswith(".pem")
                if rw._is_sensitive_filename(name) and not is_pem:
                    raise JobError("SENSITIVE_CONTENT_BLOCKED", f"sensitive filename refused: {rel_prefix / name}")
                st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    raise JobError("READONLY_SYMLINK_REFUSED", f"symlink refused: {rel_prefix / name}")
                if st.st_dev != root_st.st_dev:
                    raise JobError("READONLY_CROSS_DEVICE_REFUSED", f"cross-device entry refused: {rel_prefix / name}")
                rel_p = rel_prefix / name
                if stat.S_ISDIR(st.st_mode):
                    if st.st_uid != os.getuid():
                        raise JobError("READONLY_UNSAFE_ENTRY", f"local input subdirectory UID mismatch: {rel_p}")
                    (dest_dir / rel_p).mkdir(mode=0o700, parents=True, exist_ok=True)
                    sub_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | rw._O_NOFOLLOW | rw._O_CLOEXEC, dir_fd=cur_fd)
                    try:
                        sub_st = os.fstat(sub_fd)
                        if (sub_st.st_dev, sub_st.st_ino) != (st.st_dev, st.st_ino) or sub_st.st_uid != os.getuid():
                            raise JobError("READONLY_UNSAFE_ENTRY", f"local input subdirectory changed during staging: {rel_p}")
                        _walk(sub_fd, rel_p)
                    finally:
                        os.close(sub_fd)
                elif stat.S_ISREG(st.st_mode):
                    if st.st_nlink > 1:
                        raise JobError("READONLY_HARDLINK_REFUSED", f"hardlink refused: {rel_p}")
                    if st.st_size > max_file_bytes:
                        raise JobError(
                            "READONLY_INPUT_TOO_LARGE",
                            f"file exceeds readonly_max_file_bytes ({st.st_size} > {max_file_bytes}): {rel_p}",
                        )
                    if st.st_uid != os.getuid():
                        raise JobError("READONLY_UNSAFE_ENTRY", f"local input file UID mismatch: {rel_p}")
                    ffd = os.open(name, os.O_RDONLY | rw._O_NOFOLLOW | os.O_NONBLOCK | rw._O_CLOEXEC, dir_fd=cur_fd)
                    try:
                        fst = os.fstat(ffd)
                        if (
                            not stat.S_ISREG(fst.st_mode)
                            or fst.st_uid != os.getuid()
                            or fst.st_nlink > 1
                            or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)
                        ):
                            raise JobError("READONLY_UNSAFE_ENTRY", f"local input file identity changed: {rel_p}")
                        size, _sha, _md5, cert_class = rw._stream_copy_hash_and_scan(
                            ffd,
                            dest_dir / rel_p,
                            max_file_bytes=max_file_bytes,
                            label=f"local-dir:{alias}/{rel_p.as_posix()}",
                            is_pem=is_pem,
                            seal_mode=0o600,
                        )
                    except rw.WorkspaceError as exc:
                        raise JobError(exc.code, exc.reason) from exc
                    finally:
                        os.close(ffd)
                    file_count += 1
                    total_bytes += size
                    running_total[0] += size
                    running_files[0] += 1
                    if running_files[0] > rw.MAX_READONLY_FILES or running_total[0] > max_total_bytes:
                        raise JobError(
                            "READONLY_INPUT_TOO_LARGE",
                            f"staged readonly inputs exceeded quota ({running_total[0]} > {max_total_bytes})",
                        )
                    if cert_class:
                        public_certs.append(rel_p.as_posix())
                else:
                    raise JobError("READONLY_UNSAFE_ENTRY", f"unsupported file type refused: {rel_p}")

        _walk(src_root_fd, Path())
    finally:
        os.close(src_root_fd)

    tree_sha, verified_cnt, verified_bytes = rw.compute_tree_snapshot_sha256(dest_dir)
    return {
        "kind": "local-dir",
        "alias": alias,
        "source_path": str(src_path),
        "file_count": verified_cnt,
        "total_bytes": verified_bytes,
        "tree_sha256": tree_sha,
        "public_x509_certificates": sorted(public_certs),
        "sandbox_path": f"/work/readonly/{alias}",
    }


def _create_independent_drive_folder(
    config: JobStorageConfig,
    policy: dict[str, Any],
    subdir_name: str,
    job_id: str,
    ws_config: rw.StorageConfig,
) -> dict[str, Any]:
    parent_grant = _resolve_policy_drive_grant_effective(config, policy, require_active=True)
    if not isinstance(parent_grant, dict):
        raise JobError(
            "POLICY_DRIVE_DEST_DENIED",
            f"policy {policy.get('policy_id')!r} has no effective Drive delivery grant",
        )
    remote = str(parent_grant["remote"])
    parent_prefix = str(parent_grant["parent_prefix"])
    parent_folder_id = str(parent_grant["parent_folder_id"])
    denied_ids = set(parent_grant.get("denied_folder_ids") or []) | set(rw.HARD_DENIED_DRIVE_TOKENS)

    parent_lock = config.state_root / "policies" / f"drive-parent-{parent_folder_id}.lock"
    with rw._file_lock(parent_lock):
        # 1. Re-verify parent folder ID live!
        try:
            live_parent = rw._resolve_drive_folder_id(remote, parent_prefix, ws_config)
        except rw.WorkspaceError as exc:
            raise JobError("DRIVE_PARENT_UNVERIFIED", exc.reason) from exc
        if live_parent != parent_folder_id:
            raise JobError(
                "DRIVE_FOLDER_ID_MISMATCH",
                f"parent folder ID drifted ({live_parent!r} != {parent_folder_id!r})",
            )

        # 2. List existing children under parent_folder_id to protect historical archives.
        rc, out, err = _run_rclone_job(
            ["lsjson", "--dirs-only", "--drive-root-folder-id", parent_folder_id, remote],
            ws_config,
        )
        if rc != 0:
            raise JobError("DRIVE_LIST_FAILED", f"failed listing Drive parent {parent_folder_id}: {err.strip()[:200]}")
        try:
            existing_entries = json.loads(out or "[]")
        except json.JSONDecodeError as exc:
            raise JobError("DRIVE_LIST_FAILED", f"invalid lsjson output: {exc}") from exc
        existing_names = {
            str(e.get("Name") or "") for e in existing_entries if isinstance(e, dict) and e.get("IsDir")
        }

        final_subdir = subdir_name
        if final_subdir in existing_names:
            suffix = job_id.rsplit("-", 1)[-1]
            candidate = f"{subdir_name}-{suffix}"
            if not re.fullmatch(parent_grant["allowed_subdir_pattern"], candidate):
                raise JobError(
                    "DRIVE_TARGET_COLLISION",
                    f"Drive subdir {subdir_name!r} already exists and fallback {candidate!r} violates policy pattern",
                )
            if candidate in existing_names:
                raise JobError(
                    "DRIVE_TARGET_COLLISION",
                    f"Drive destination {candidate!r} already exists under {parent_folder_id}",
                )
            final_subdir = candidate

        # 3. Create independent directory under verified parent_folder_id.
        rc_mk, _out_mk, err_mk = _run_rclone_job(
            ["mkdir", "--drive-root-folder-id", parent_folder_id, f"{remote}{final_subdir}"],
            ws_config,
        )
        if rc_mk != 0:
            raise JobError("DRIVE_MKDIR_FAILED", f"rclone mkdir failed for {final_subdir!r}: {err_mk.strip()[:200]}")

        # 4. Read back exact Folder ID and verify uniqueness + not denied.
        rc_ls2, out_ls2, err_ls2 = _run_rclone_job(
            ["lsjson", "--dirs-only", "--drive-root-folder-id", parent_folder_id, remote],
            ws_config,
        )
        if rc_ls2 != 0:
            raise JobError("DRIVE_FOLDER_ID_LOOKUP_FAILED", f"failed reading created folder ID: {err_ls2.strip()[:200]}")
        try:
            entries_after = json.loads(out_ls2 or "[]")
        except json.JSONDecodeError as exc:
            raise JobError("DRIVE_FOLDER_ID_LOOKUP_FAILED", f"invalid lsjson output after mkdir: {exc}") from exc
        matches = [
            e for e in entries_after if isinstance(e, dict) and e.get("IsDir") and e.get("Name") == final_subdir
        ]
        if len(matches) != 1 or not isinstance(matches[0].get("ID"), str) or not matches[0]["ID"].strip():
            raise JobError(
                "DRIVE_FOLDER_ID_AMBIGUOUS",
                f"expected exactly 1 Drive folder named {final_subdir!r} under {parent_folder_id}, found {len(matches)}",
            )
        target_folder_id = matches[0]["ID"].strip()
        if target_folder_id in denied_ids:
            raise JobError("DRIVE_DESTINATION_FORBIDDEN", f"resolved folder ID is hard-denied: {target_folder_id!r}")
        full_prefix = f"{remote}{parent_prefix}/{final_subdir}"
        return {
            "remote": remote,
            "parent_prefix": parent_prefix,
            "parent_folder_id": parent_folder_id,
            "subdir_name": final_subdir,
            "full_prefix": full_prefix,
            "target_folder_id": target_folder_id,
            "folder_url": f"https://drive.google.com/drive/folders/{target_folder_id}",
        }


def _render_task_brief(record: dict[str, Any], input_manifest: dict[str, Any]) -> str:
    req = record["request"]
    prompt = req["prompt"]
    dlv_dir = prompt["deliverables_dir"]
    lines = [
        f"# {prompt['title']}",
        "",
        "## Execution Contract (Host-Pinned)",
        f"- job_id: `{record['job_id']}`",
        f"- task_id: `{record['task_id']}`",
        f"- policy_id: `{record['policy_id']}` (`{record['policy_sha256'][:16]}...`)",
        f"- contract_sha256: `{record['contract_sha256']}`",
        f"- network_profile: `{req['network_profile']}`",
        f"- deliverables_dir: `/work/research/{dlv_dir}`",
        "",
        "## Sandbox Workspace Paths",
        "- Writable working directory: `/work/research`",
        "- Read-only sealed inputs: `/work/readonly` (immutable, EROFS)",
        "- Verified environment preflight report: `/work/research/preflight_report.json`",
        "- Controlled public-data egress client (when network_profile=public-data): "
        "`/work/runtime/research_egress_client.py` (`fetch_response`, `fetch_bytes`, `download_file`)",
        "",
        "## Staged Read-Only Inputs",
    ]
    for entry in input_manifest.get("entries", []):
        lines.append(
            f"- `{entry['alias']}` ({entry['kind']}): `{entry['sandbox_path']}` "
            f"bytes={entry.get('total_bytes', entry.get('bytes'))}"
        )
    lines.extend(
        [
            "",
            "## Required Completion & Checkpoint Protocol",
            f"1. Write all final deliverable files under `/work/research/{dlv_dir}/`.",
            "2. Do NOT attempt to upload to Google Drive yourself; host automation will snapshot, "
            "dry-run, upload, and verify Size+MD5 readback automatically after you exit.",
            "3. When research execution is complete (or blocked with preserved evidence), write "
            "`/work/research/JOB_RESULT.json` with valid JSON:",
            '   `{"status": "COMPLETE" | "PARTIAL" | "BLOCKED", "summary": "...", '
            f'"deliverables_dir": "{dlv_dir}", "blockers": [], "pending_decisions": []}}`',
            "4. If more time/turns are needed before finishing, write `/work/research/.job_checkpoint.json`:",
            '   `{"needs_continuation": true, "completed_steps": [...], "next_step": "...", "notes": "..."}`',
            "",
            "## Task Instructions",
            "",
            prompt["brief_markdown"],
            "",
        ]
    )
    return "\n".join(lines)


def _run_sandbox_preflight(
    config: JobStorageConfig,
    workspace_id: str,
    preflight_spec: dict[str, Any],
    deliverables_dir: str,
) -> dict[str, Any]:
    """Run real in-sandbox environment verification inside bwrap and save preflight_report.json."""
    script = r"""
import hashlib, importlib, json, os, shutil, subprocess, sys
from pathlib import Path

spec = json.loads(sys.argv[1])
dlv_dir = sys.argv[2]
report = {
    "ok": True,
    "python_executable": sys.executable,
    "python_version": sys.version.split()[0],
    "python_imports": {},
    "cli_tools": {},
    "pdf_probe": None,
    "readonly_immutable_ok": False,
    "work_writable_ok": False,
    "http_probes": [],
    "errors": [],
}

for mod_name in spec.get("python_imports") or []:
    try:
        mod = importlib.import_module(mod_name)
        report["python_imports"][mod_name] = {
            "ok": True,
            "version": str(getattr(mod, "__version__", "unknown")),
        }
    except Exception as exc:
        report["python_imports"][mod_name] = {"ok": False, "error": str(exc)}
        report["errors"].append(f"python import failed: {mod_name}: {exc}")

for tool_name in spec.get("cli_tools") or []:
    found = shutil.which(tool_name)
    if not found:
        report["cli_tools"][tool_name] = {"ok": False, "path": None}
        report["errors"].append(f"cli tool missing: {tool_name}")
    else:
        report["cli_tools"][tool_name] = {"ok": True, "path": found}

# Verify /work/readonly is non-writable.
try:
    probe_ro = Path("/work/readonly/.preflight_write_probe")
    probe_ro.write_text("should-fail", encoding="utf-8")
    probe_ro.unlink(missing_ok=True)
    report["readonly_immutable_ok"] = False
    report["errors"].append("/work/readonly was unexpectedly writable")
except OSError:
    report["readonly_immutable_ok"] = True

# Verify /work/research is writable and create deliverables_dir.
try:
    dlv_path = Path("/work/research") / dlv_dir
    dlv_path.mkdir(parents=True, exist_ok=True)
    probe_rw = Path("/work/research/.preflight_rw_probe")
    probe_rw.write_text("ok\n", encoding="utf-8")
    probe_rw.unlink(missing_ok=True)
    report["work_writable_ok"] = True
except OSError as exc:
    report["work_writable_ok"] = False
    report["errors"].append(f"/work/research not writable: {exc}")

pdf_rel = spec.get("pdf_probe_relpath")
if pdf_rel:
    pdf_path = Path("/work/readonly") / pdf_rel
    if not pdf_path.is_file():
        report["pdf_probe"] = {"ok": False, "path": str(pdf_path), "error": "file not found"}
        report["errors"].append(f"pdf_probe missing: {pdf_path}")
    else:
        h = hashlib.sha256()
        total = 0
        with pdf_path.open("rb") as fh:
            while True:
                chunk = fh.read(262144)
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
        pinfo = subprocess.run(["pdfinfo", str(pdf_path)], capture_output=True, text=True, check=False)
        ptext = subprocess.run(
            ["pdftotext", "-f", "1", "-l", "1", str(pdf_path), "-"],
            capture_output=True,
            text=True,
            check=False,
        )
        ok_pdf = pinfo.returncode == 0 and ptext.returncode == 0 and bool(ptext.stdout.strip())
        report["pdf_probe"] = {
            "ok": ok_pdf,
            "path": str(pdf_path),
            "bytes": total,
            "sha256": h.hexdigest(),
            "pdfinfo_rc": pinfo.returncode,
            "pdftotext_rc": ptext.returncode,
            "page1_chars": len(ptext.stdout),
        }
        if not ok_pdf:
            report["errors"].append(
                f"pdf_probe parse failed: pdfinfo={pinfo.returncode} pdftotext={ptext.returncode}"
            )

http_probes = spec.get("http_probes") or []
if http_probes:
    import research_egress_client as eg
    for pr in http_probes:
        try:
            raw, meta = eg.fetch_bytes(
                pr["url"],
                method=pr.get("method", "GET"),
                referer=pr.get("referer"),
                body=pr.get("body"),
                content_type=pr.get("content_type"),
                timeout=20.0,
            )
            report["http_probes"].append(
                {
                    "name": pr.get("name"),
                    "url": pr["url"],
                    "ok": True,
                    "status": meta.get("status"),
                    "bytes": len(raw),
                    "sha256": meta.get("body_sha256"),
                }
            )
        except Exception as exc:
            report["http_probes"].append(
                {
                    "name": pr.get("name"),
                    "url": pr["url"],
                    "ok": False,
                    "required": bool(pr.get("required", True)),
                    "error": str(exc)[:240],
                }
            )
            if pr.get("required", True):
                report["errors"].append(f"required http probe failed ({pr.get('name')}): {exc}")

report["ok"] = len(report["errors"]) == 0
Path("/work/research/preflight_report.json").write_text(
    json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
print(json.dumps(report, ensure_ascii=False, sort_keys=True))
raise SystemExit(0 if report["ok"] else 2)
"""
    rc, _exec_res = rw.execute_in_workspace(
        config.ws_config,
        workspace_id,
        ["python3", "-c", script, json.dumps(preflight_spec, ensure_ascii=False), deliverables_dir],
        session_id=f"preflight-{workspace_id}",
        run_id=f"pf-{secrets.token_hex(4)}",
        timeout_seconds=180.0,
    )
    ws_rec, _k, _mp, _ap, _lp = rw.load_and_verify_workspace(
        config.ws_config, workspace_id, verify_readonly_snapshot=False
    )
    report = _read_optional_work_json(Path(ws_rec["work_dir"]), "preflight_report.json", max_bytes=262_144)
    if report is None:
        raise JobError("JOB_PREFLIGHT_FAILED", f"sandbox preflight exited rc={rc} without valid preflight_report.json")
    if rc != 0 or report.get("ok") is not True:
        errs = "; ".join(str(e) for e in (report.get("errors") or [f"rc={rc}"]))
        raise JobError("JOB_PREFLIGHT_FAILED", f"real environment preflight failed: {errs[:300]}")
    return report


# ---------------------------------------------------------------------------
# Single Isolated AGY Execution & Bounded Continuation
# ---------------------------------------------------------------------------


def _build_worker_prompt(record: dict[str, Any], segment_index: int, checkpoint: dict[str, Any] | None) -> str:
    dlv_dir = record["request"]["prompt"]["deliverables_dir"]
    parts = [
        f"You are executing isolated Research Workspace job `{record['job_id']}` (task `{record['task_id']}`, segment {segment_index}).",
        "Read `/work/readonly/job_contract/TASK_BRIEF.md`, `/work/readonly/job_contract/JOB_CONTRACT.json`, "
        "`/work/readonly/job_contract/INPUT_MANIFEST.json`, and `/work/research/preflight_report.json` first.",
        "Execute all computation inside `/work/research` using `/work/readonly` as sealed read-only inputs. "
        "For authorized public HTTP/HTTPS data fetches, import `/work/runtime/research_egress_client.py`.",
        f"Write all final deliverable artifacts into `/work/research/{dlv_dir}/`.",
        "Do NOT attempt to run `rclone`, modify host repositories, or upload to Google Drive — host automation handles verified Drive delivery automatically after you exit.",
        "Before finishing, ALWAYS write `/work/research/JOB_RESULT.json` (with `status`: COMPLETE|PARTIAL|BLOCKED, `summary`, `deliverables_dir`, `blockers`, `pending_decisions`). "
        "If additional segments are needed before finishing, write `/work/research/.job_checkpoint.json` with `{\"needs_continuation\": true, ...}`.",
    ]
    if checkpoint is not None:
        parts.append(
            "CONTINUATION CONTEXT: Read `/work/research/.job_checkpoint.json` and resume from prior saved state without discarding completed work."
        )
    return "\n\n".join(parts)


def _resolve_trusted_agent_session_bin() -> str:
    """Resolve `agent-session` strictly from trusted user bin/tool dirs with safe permissions."""
    home = Path.home().resolve(strict=False)
    allowed_link_dirs = (
        (home / "bin").resolve(strict=False),
        (home / ".local" / "bin").resolve(strict=False),
        (home / ".local" / "share" / "uv" / "tools").resolve(strict=False),
    )
    candidates: list[Path] = []
    if sys.argv and sys.argv[0]:
        with suppress(OSError):
            candidates.append(Path(sys.argv[0]).resolve(strict=True).parent / "agent-session")
    candidates.extend(
        [
            home / "bin" / "agent-session",
            home / ".local" / "bin" / "agent-session",
            home / ".local" / "share" / "uv" / "tools" / "coding-agent-toolchain" / "bin" / "agent-session",
        ]
    )
    found = shutil.which("agent-session")
    if found:
        candidates.append(Path(found))
    for cand in candidates:
        try:
            lex_parent = cand.parent.resolve(strict=True)
            resolved = cand.resolve(strict=True)
            est = resolved.stat()
        except OSError:
            continue
        if not any(lex_parent == d or lex_parent.is_relative_to(d) for d in allowed_link_dirs):
            continue
        if not any(resolved == d or resolved.is_relative_to(d) for d in allowed_link_dirs):
            continue
        if (
            stat.S_ISREG(est.st_mode)
            and os.access(resolved, os.X_OK)
            and rguard.is_safe_owner_and_mode(est, allow_root=True)
        ):
            return str(resolved)
    raise JobError(
        "SESSION_BIN_UNSAFE",
        "trusted agent-session executable not found in user bin/uv tool directories",
    )


def _read_bounded_tail(path: Path, max_bytes: int = 262_144) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | rw._O_NOFOLLOW | os.O_NONBLOCK | rw._O_CLOEXEC)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return ""
        if st.st_size > max_bytes:
            os.lseek(fd, st.st_size - max_bytes, os.SEEK_SET)
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            data = os.read(fd, min(65536, remaining))
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def _spawn_detached_supervised_command(
    cmd: list[str],
    *,
    env: dict[str, str],
    stdout_path: Path,
    stderr_path: Path,
    timeout_seconds: float,
) -> int:
    """Run ``cmd`` via a double-forked detached supervisor reparented away from guarded ancestors.

    Detaching via bootstrap -> fork -> supervisor breaks `/proc` ancestry from any outer
    `canonical-readonly` (`crs-settings-*`) AGY session so the launched `agent-session`
    and isolated Research Workspace AGY never trigger `MODE_UPGRADE_FORBIDDEN` or
    `SESSION_AUTH_AMBIGUOUS`, while preserving strict timeout + PGID termination.
    """
    stdout_fd = os.open(
        stdout_path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | rw._O_NOFOLLOW | rw._O_CLOEXEC,
        0o600,
    )
    stderr_fd = os.open(
        stderr_path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | rw._O_NOFOLLOW | rw._O_CLOEXEC,
        0o600,
    )
    os.fchmod(stdout_fd, 0o600)
    os.fchmod(stderr_fd, 0o600)
    pid_r, pid_w = os.pipe()
    rc_r, rc_w = os.pipe()
    os.set_inheritable(pid_r, False)
    os.set_inheritable(pid_w, True)
    os.set_inheritable(rc_r, False)
    os.set_inheritable(rc_w, True)
    os.set_inheritable(stdout_fd, True)
    os.set_inheritable(stderr_fd, True)

    trampoline = (
        "import json, os, signal, subprocess, sys, time\n"
        "pid_w, rc_w, out_fd, err_fd = map(int, sys.argv[1:5])\n"
        "cmd = json.loads(sys.argv[5])\n"
        "os.setsid()\n"
        "boot_pid = os.getpid()\n"
        "child = os.fork()\n"
        "if child > 0:\n"
        "    os._exit(0)\n"
        "reparent_deadline = time.monotonic() + 5.0\n"
        "while os.getppid() == boot_pid and time.monotonic() < reparent_deadline:\n"
        "    time.sleep(0.005)\n"
        "if os.getppid() == boot_pid:\n"
        "    os._exit(125)\n"
        "os.setsid()\n"
        "os.write(pid_w, f'{os.getpid()}\\n'.encode('ascii'))\n"
        "os.close(pid_w)\n"
        "proc = None\n"
        "def _fwd(signum, _frame):\n"
        "    if proc is not None and proc.poll() is None:\n"
        "        try:\n"
        "            proc.send_signal(signum)\n"
        "        except OSError:\n"
        "            pass\n"
        "signal.signal(signal.SIGTERM, _fwd)\n"
        "signal.signal(signal.SIGINT, _fwd)\n"
        "rc = 127\n"
        "try:\n"
        "    proc = subprocess.Popen(cmd, stdout=out_fd, stderr=err_fd, close_fds=True)\n"
        "    os.close(out_fd)\n"
        "    os.close(err_fd)\n"
        "    rc = proc.wait()\n"
        "except Exception as exc:\n"
        "    try:\n"
        "        os.write(err_fd, f'detached launcher error: {exc}\\n'.encode('utf-8', 'replace'))\n"
        "    except OSError:\n"
        "        pass\n"
        "    rc = 126\n"
        "finally:\n"
        "    try:\n"
        "        os.write(rc_w, f'{rc}\\n'.encode('ascii'))\n"
        "    except OSError:\n"
        "        pass\n"
        "    try:\n"
        "        os.close(rc_w)\n"
        "    except OSError:\n"
        "        pass\n"
        "os._exit(0)\n"
    )
    supervisor_pid: int | None = None
    completed = False

    def _terminate_supervisor(pid: int) -> None:
        with suppress(OSError):
            os.killpg(pid, signal.SIGTERM)
        grace_end = time.monotonic() + 10.0
        while time.monotonic() < grace_end:
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                return
            except OSError:
                break
            time.sleep(0.05)
        with suppress(OSError):
            os.killpg(pid, signal.SIGKILL)

    try:
        try:
            bootstrap = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    trampoline,
                    str(pid_w),
                    str(rc_w),
                    str(stdout_fd),
                    str(stderr_fd),
                    json.dumps(cmd),
                ],
                env=env,
                pass_fds=(pid_w, rc_w, stdout_fd, stderr_fd),
                close_fds=True,
            )
        finally:
            for fd in (pid_w, rc_w, stdout_fd, stderr_fd):
                with suppress(OSError):
                    os.close(fd)

        bootstrap.wait(timeout=15.0)
        pid_buf = bytearray()
        pid_deadline = time.monotonic() + 15.0
        while True:
            rem = pid_deadline - time.monotonic()
            if rem <= 0:
                break
            rlist, _, _ = select.select([pid_r], [], [], rem)
            if not rlist:
                break
            chunk = os.read(pid_r, 64)
            if not chunk:
                break
            pid_buf.extend(chunk)
            if b"\n" in pid_buf:
                break
        pid_txt = pid_buf.decode("ascii", errors="replace").strip()
        if not pid_txt.isdigit():
            raise JobError("DETACHED_LAUNCH_FAILED", f"failed receiving detached supervisor PID (got {pid_txt!r})")
        supervisor_pid = int(pid_txt)

        rc_buf = bytearray()
        deadline = time.monotonic() + max(1.0, float(timeout_seconds))
        timed_out = False
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                break
            rlist, _, _ = select.select([rc_r], [], [], min(rem, 1.0))
            if rlist:
                chunk = os.read(rc_r, 64)
                if not chunk:
                    break
                rc_buf.extend(chunk)
                if b"\n" in rc_buf:
                    break
        if timed_out:
            with suppress(OSError):
                os.killpg(supervisor_pid, signal.SIGTERM)
            grace_end = time.monotonic() + 10.0
            while time.monotonic() < grace_end:
                rlist, _, _ = select.select([rc_r], [], [], min(0.5, max(0.05, grace_end - time.monotonic())))
                if rlist:
                    chunk = os.read(rc_r, 64)
                    if not chunk:
                        break
                    rc_buf.extend(chunk)
                    if b"\n" in rc_buf:
                        break
            if b"\n" not in rc_buf:
                with suppress(OSError):
                    os.killpg(supervisor_pid, signal.SIGKILL)
                completed = True
                return 124
        completed = True
        rc_txt = rc_buf.decode("ascii", errors="replace").strip().splitlines()[0] if rc_buf.strip() else ""
        try:
            return int(rc_txt)
        except ValueError:
            return 124 if timed_out else 125
    finally:
        if supervisor_pid is not None and not completed:
            _terminate_supervisor(supervisor_pid)
        with suppress(OSError):
            os.close(pid_r)
        with suppress(OSError):
            os.close(rc_r)


def _invoke_isolated_segment(
    config: JobStorageConfig,
    *,
    workspace_id: str,
    client_id: str,
    job_id: str,
    segment_index: int,
    prompt_text: str,
    model: str | None,
    effort: str | None,
    timeout_seconds: int,
) -> tuple[int, str, str]:
    if client_id == "codex":
        client_args = []
        if model:
            client_args.extend(["--model", model])
        if effort:
            client_args.extend(["--effort", effort])
        client_args.extend(["--", prompt_text])
    else:
        client_args = [
            "--disable-slash-commands",
            "--mode",
            "accept-edits",
            "--output-format",
            "json",
            "--print-timeout",
            f"{int(timeout_seconds)}s",
        ]
        if model:
            client_args.extend(["--model", model])
        if effort:
            client_args.extend(["--effort", effort])
        client_args.extend(["--print", prompt_text])

    if config.session_launcher is not None:
        return config.session_launcher(
            workspace_id=workspace_id,
            job_id=job_id,
            segment_index=segment_index,
            client_args=client_args,
            timeout_seconds=timeout_seconds,
        )

    seg_dir = config.state_root / "jobs" / job_id / "segments" / f"seg-{segment_index:02d}"
    rw._ensure_private_dir(seg_dir, create=True)
    stdout_path = seg_dir / "stdout.log"
    stderr_path = seg_dir / "stderr.log"

    sess_bin = _resolve_trusted_agent_session_bin()
    cmd = [
        sess_bin,
        "--mode",
        "research-workspace",
        "--workspace-id",
        workspace_id,
        "--client",
        client_id,
        "--session-id",
        f"{job_id}-s{segment_index}-{secrets.token_hex(3)}",
        "--",
        *client_args,
    ]
    child_env = dict(os.environ)
    for k in (
        "CONTROLLER_WRITER_MODE",
        "CONTROLLER_WRITER_CONTEXT",
        "AGENT_SESSION_MODE",
        "RESEARCH_WORKSPACE_ID",
        "RESEARCH_WORKSPACE_MODE",
    ):
        child_env.pop(k, None)
    rc = _spawn_detached_supervised_command(
        cmd,
        env=child_env,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        timeout_seconds=float(timeout_seconds) + 120.0,
    )
    out_txt = _read_bounded_tail(stdout_path)
    err_txt = _read_bounded_tail(stderr_path)
    return rc, out_txt, err_txt


def _read_optional_work_json(work_dir: Path, rel_name: str, *, max_bytes: int = 65_536) -> dict[str, Any] | None:
    if not rel_name or "/" in rel_name or "\\" in rel_name or rel_name in {".", ".."} or "\x00" in rel_name:
        return None
    try:
        dir_fd = os.open(work_dir, os.O_RDONLY | os.O_DIRECTORY | rw._O_NOFOLLOW | rw._O_CLOEXEC)
    except OSError:
        return None
    try:
        try:
            fd = os.open(
                rel_name,
                os.O_RDONLY | rw._O_NOFOLLOW | os.O_NONBLOCK | rw._O_CLOEXEC,
                dir_fd=dir_fd,
            )
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != os.getuid()
                or st.st_nlink > 1
                or st.st_size > max_bytes
            ):
                return None
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None
                chunks.append(chunk)
            raw = b"".join(chunks).decode("utf-8")
            data = json.loads(raw)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)
    return data if isinstance(data, dict) else None


def _sanitize_job_result(raw: dict[str, Any] | None) -> dict[str, Any] | None:
    """Bound and whitelist untrusted worker JOB_RESULT.json before persisting in signed job manifest."""
    if not isinstance(raw, dict):
        return None

    def _str_list(val: Any, limit: int = 50, item_max: int = 300) -> list[str]:
        if not isinstance(val, list):
            return []
        return [str(x)[:item_max] for x in val[:limit]]

    out: dict[str, Any] = {
        "status": str(raw.get("status") or "COMPLETE").strip().upper()[:32],
        "summary": str(raw.get("summary") or "").strip()[:2000],
        "deliverables_dir": str(raw.get("deliverables_dir") or "").strip()[:200],
        "blockers": _str_list(raw.get("blockers")),
        "pending_decisions": _str_list(raw.get("pending_decisions")),
    }
    if isinstance(raw.get("evidence_notes"), list):
        out["evidence_notes"] = _str_list(raw.get("evidence_notes"))
    return out


def _deliver_job_artifacts(
    config: JobStorageConfig,
    record: dict[str, Any],
    key: bytes,
    mpath: Path,
    apath: Path,
    lpath: Path,
) -> dict[str, Any]:
    _assert_job_policy_active(config, record)
    drive_target = record.get("drive_target")
    workspace_id = record.get("workspace_id")
    dlv_req = record["request"].get("drive_delivery")
    if not drive_target or not workspace_id or not dlv_req:
        raise JobError("DELIVERY_NOT_CONFIGURED", "job does not have a bound Drive delivery target")

    source_rel = str(dlv_req["source"])
    dest_prefix = str(drive_target["full_prefix"])
    max_retries = int(record["request"]["quotas"]["max_retries"])

    # Confirm workspace has zero active sessions/executions before staging deliverables.
    ws_info = rw.inspect_workspace(config.ws_config, workspace_id)
    ws_rec = ws_info["workspace"]
    if ws_rec.get("active_session") is not None or ws_rec.get("active_execution") is not None:
        raise JobError(
            "WORKSPACE_PROCESS_STILL_ACTIVE",
            "cannot deliver while research workspace still has an active session or execution",
        )

    prior_delivery_status = record.get("delivery_status")
    prior_dry_receipt = record.get("dry_run_receipt")
    skip_dry_run = (
        prior_delivery_status in {"PARTIAL_FAILED", "PARTIAL_INTERRUPTED"}
        and isinstance(prior_dry_receipt, dict)
    )

    with rw._file_lock(lpath):
        cur, key_l, mp_l, ap_l, _lp = _load_and_verify_job(config, record["job_id"])
        cur["state"] = "DELIVERING"
        cur["delivery_status"] = "UPLOADING" if skip_dry_run else "DRY_RUN_PENDING"
        _sign_and_write_job(mp_l, cur, key_l)
        rw._append_audit_chained(
            ap_l,
            key_l,
            {
                "at": _now_iso(),
                "event": "job_deliver_start",
                "job_id": cur["job_id"],
                "workspace_id": workspace_id,
                "destination": dest_prefix,
                "target_folder_id": drive_target["target_folder_id"],
                "skip_dry_run": skip_dry_run,
            },
        )

    # Step 1: Dry-run preflight (skipped only when retrying after an actual interrupted/partial upload).
    dry_receipt: dict[str, Any] | None = prior_dry_receipt if skip_dry_run else None
    if not skip_dry_run:
        _assert_job_policy_active(config, record)
        try:
            dry_res = rw.deliver_from_workspace(
                config.ws_config,
                workspace_id,
                source=source_rel,
                destination=dest_prefix,
                dry_run=True,
            )
            dry_receipt = dry_res["receipt"]
        except rw.WorkspaceError as exc:
            with rw._file_lock(lpath):
                cur, key_l, mp_l, ap_l, _lp = _load_and_verify_job(config, record["job_id"])
                cur["state"] = "DELIVERY_FAILED"
                cur["delivery_status"] = "DRY_RUN_FAILED"
                cur["last_error"] = {"code": exc.code, "reason": exc.reason}
                _sign_and_write_job(mp_l, cur, key_l)
                rw._append_audit_chained(
                    ap_l,
                    key_l,
                    {"at": _now_iso(), "event": "job_deliver_dry_run_failed", "job_id": cur["job_id"], "code": exc.code},
                )
            raise JobError(exc.code, exc.reason) from exc

        with rw._file_lock(lpath):
            cur, key_l, mp_l, _ap, _lp = _load_and_verify_job(config, record["job_id"])
            cur["delivery_status"] = "UPLOADING"
            cur["dry_run_receipt"] = dry_receipt
            _sign_and_write_job(mp_l, cur, key_l)

    # Step 2: Formal upload + remote Size/MD5 readback with bounded retry on partial failure.
    last_exc: rw.WorkspaceError | None = None
    formal_res: dict[str, Any] | None = None
    for attempt in range(max_retries + 1):
        _assert_job_policy_active(config, record)
        try:
            formal_res = rw.deliver_from_workspace(
                config.ws_config,
                workspace_id,
                source=source_rel,
                destination=dest_prefix,
                dry_run=False,
            )
            last_exc = None
            break
        except rw.WorkspaceError as exc:
            last_exc = exc
            if exc.code in {
                "DRIVE_OVERWRITE_REFUSED",
                "DRIVE_REMOTE_AMBIGUOUS",
                "SENSITIVE_CONTENT_BLOCKED",
                "DRIVE_FOLDER_ID_MISMATCH",
                "WORKSPACE_PROCESS_STILL_ACTIVE",
                "POLICY_CHANGED_OR_REVOKED",
                "DRIVE_GRANT_REVOKED",
            }:
                break
            if attempt < max_retries:
                with suppress(rw.WorkspaceError):
                    rw.recover_workspace(config.ws_config, workspace_id)

    if last_exc is not None or formal_res is None:
        assert last_exc is not None
        with rw._file_lock(lpath):
            cur, key_l, mp_l, ap_l, _lp = _load_and_verify_job(config, record["job_id"])
            cur["state"] = "DELIVERY_FAILED"
            cur["delivery_status"] = "PARTIAL_FAILED"
            cur["dry_run_receipt"] = dry_receipt
            cur["last_error"] = {"code": last_exc.code, "reason": last_exc.reason}
            _sign_and_write_job(mp_l, cur, key_l)
            rw._append_audit_chained(
                ap_l,
                key_l,
                {
                    "at": _now_iso(),
                    "event": "job_deliver_failed",
                    "job_id": cur["job_id"],
                    "code": last_exc.code,
                    "reason": last_exc.reason,
                },
            )
        raise JobError(last_exc.code, last_exc.reason) from last_exc

    receipt = formal_res["receipt"]
    with rw._file_lock(lpath):
        cur, key_l, mp_l, ap_l, _lp = _load_and_verify_job(config, record["job_id"])
        cur["state"] = "VERIFIED_DELIVERED"
        cur["delivery_status"] = str(receipt.get("status") or "VERIFIED_DELIVERED")
        cur["dry_run_receipt"] = dry_receipt
        cur["delivery_receipt"] = receipt
        cur["last_error"] = None
        _sign_and_write_job(mp_l, cur, key_l)
        rw._append_audit_chained(
            ap_l,
            key_l,
            {
                "at": _now_iso(),
                "event": "job_verified_delivered",
                "job_id": cur["job_id"],
                "workspace_id": workspace_id,
                "target_folder_id": drive_target["target_folder_id"],
                "verified_files": len(receipt.get("verified_files") or []),
            },
        )
        return cur


# ---------------------------------------------------------------------------
# Full Autonomous Orchestrator (`run_job` & `recover_job`)
# ---------------------------------------------------------------------------


def _require_job_executor(config: JobStorageConfig, record: dict[str, Any]) -> None:
    if record["request"]["client_id"] != "codex":
        return
    version = client_adapters.accepted_codex_version(
        config.governance_root or config.ws_config.governance_root, record["request"]["network_profile"]
    )
    if not version:
        raise JobError("CODEX_RESEARCH_GUARD_UNAVAILABLE", client_adapters.CODEX_GUARD_LIMIT)
    try:
        rw.codex_host_auth_file(record["request"]["allowed_domains"])
        current = subprocess.check_output([str(rw.resolve_codex_client()), "--version"], text=True, timeout=10)
    except rw.WorkspaceError as exc:
        raise JobError(exc.code, exc.reason) from exc
    if current.strip() != version:
        raise JobError("CODEX_VERSION_CHANGED", "repeat host acceptance of the installed Codex version")


def run_job(
    config: JobStorageConfig,
    job_id: str,
    *,
    no_deliver: bool = False,
    max_segments_override: int | None = None,
) -> dict[str, Any]:
    """Advance a Research Job autonomously through prepare -> preflight -> AGY -> verified delivery."""
    caller = _get_caller_context(config)
    _jdir, _mpath, _apath, lpath = _job_paths(config.state_root, job_id)
    _ensure_jobs_dirs(config)
    reg_lock = config.state_root / "jobs" / "registry.lock"
    claimed_identity: dict[str, Any] | None = None

    # Claim exclusive orchestrator slot (consistent lock order: registry.lock -> job.lock).
    with rw._file_lock(reg_lock), rw._file_lock(lpath):
        record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
        if record["state"] == "CANCELLED":
            raise JobError("JOB_CANCELLED", f"job {job_id!r} is CANCELLED")
        policy = _assert_job_policy_active(config, record)
        _assert_caller_authorized_for_job(caller, policy=policy, task_id=record["task_id"], action="run")
        if record["state"] == "VERIFIED_DELIVERED":
            return {"ok": True, "command": "job run", "already_delivered": True, "job": record}
        _require_job_executor(config, record)
        active_orch = record.get("active_orchestrator")
        if active_orch is not None:
            if rw.is_process_identity_alive(active_orch):
                raise JobError(
                    "JOB_ACTIVE_PROCESS_ALIVE",
                    f"job {job_id!r} already has a live orchestrator (pid={active_orch.get('pid')})",
                )
            raise JobError(
                "JOB_RECOVERY_REQUIRED",
                f"job {job_id!r} had an interrupted orchestrator; run `research-workspace job recover --job-id {job_id}` first",
            )

        # Enforce revision precedence and single live executor per task_id across revisions.
        jobs_root = config.state_root / "jobs"
        cur_rev = int(record.get("revision", 1))
        for child in sorted(jobs_root.iterdir()):
            if not child.is_dir() or child.is_symlink() or child.name == job_id or not (child / "manifest.json").is_file():
                continue
            try:
                sib, _sk, _smp, _sap, _slp = _load_and_verify_job(config, child.name)
            except JobError as exc:
                if exc.code in {"JOB_TAMPERED", "JOB_AUDIT_TAMPERED"}:
                    raise
                continue
            if sib.get("task_id") != record["task_id"]:
                continue
            if (
                sib.get("idempotency_key") == record.get("idempotency_key")
                and int(sib.get("revision", 1)) > cur_rev
                and sib.get("state") != "CANCELLED"
            ):
                raise JobError(
                    "JOB_SUPERSEDED",
                    f"job {job_id!r} (rev {cur_rev}) is superseded by newer revision {sib['job_id']!r} (rev {sib.get('revision')})",
                )
            sib_orch = sib.get("active_orchestrator")
            if sib_orch is not None and rw.is_process_identity_alive(sib_orch):
                raise JobError(
                    "TASK_CONCURRENT_REVISION_ACTIVE",
                    f"task {record['task_id']!r} already has live orchestrator on sibling job {sib['job_id']!r} (pid={sib_orch.get('pid')})",
                )

        claimed_identity = rw.current_process_identity()
        record["active_orchestrator"] = claimed_identity
        _sign_and_write_job(mpath, record, key)

    staging_job_dir = config.staging_root / job_id
    try:
        # Phase 1: PREPARING -> INPUTS_READY -> WORKSPACE_REGISTERED
        if record["state"] in {"SUBMITTED", "PREPARING", "INPUTS_READY", "FAILED"} and not record.get("workspace_id"):
            with rw._file_lock(lpath):
                record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
                record["state"] = "PREPARING"
                record["last_error"] = None
                _sign_and_write_job(mpath, record, key)
                rw._append_audit_chained(
                    apath, key, {"at": _now_iso(), "event": "job_preparing", "job_id": job_id}
                )

            req = record["request"]
            quotas = req["quotas"]
            max_ro_file = int(quotas["readonly_max_file_bytes"])
            max_ro_total = int(quotas["readonly_max_total_bytes"])

            # Fresh isolated per-job staging directory (never mutates shared checkpoints).
            if staging_job_dir.exists():
                shutil.rmtree(staging_job_dir)
            rw._ensure_private_dir(staging_job_dir.parent, create=True)
            rw._ensure_private_dir(staging_job_dir, create=True)
            staged_inputs_root = staging_job_dir / "inputs"
            rw._ensure_private_dir(staged_inputs_root, create=True)

            manifest_entries: list[dict[str, Any]] = []
            running_total = [0]
            running_files = [0]

            # 1a. Fetch Drive inputs by exact authorized ID.
            drive_aliases: set[str] = set()
            for ditem in req.get("drive_inputs") or []:
                dest_file = staged_inputs_root / ditem["alias"] / ditem["filename"]
                try:
                    info = _fetch_drive_input_file(ditem, dest_file, config.ws_config, max_file_bytes=max_ro_file)
                    running_total[0] += int(info["bytes"])
                    running_files[0] += 1
                    if running_files[0] > rw.MAX_READONLY_FILES or running_total[0] > max_ro_total:
                        raise JobError("READONLY_INPUT_TOO_LARGE", "readonly inputs exceeded readonly quotas")
                    manifest_entries.append(info)
                    drive_aliases.add(ditem["alias"])
                except JobError:
                    if ditem.get("required", True):
                        raise

            # 1b. Stage local inputs with streaming copy, secret scan, and public X.509 cert classification.
            local_aliases: list[str] = []
            for litem in req.get("local_inputs") or []:
                info = _stage_local_input_tree(
                    litem,
                    staged_inputs_root,
                    allowed_roots=list(policy.get("allowed_input_roots") or []),
                    max_file_bytes=max_ro_file,
                    max_total_bytes=max_ro_total,
                    running_total=running_total,
                    running_files=running_files,
                )
                manifest_entries.append(info)
                local_aliases.append(litem["alias"])

            # 1c. Create independent Drive destination folder & bind real Folder ID.
            drive_target = record.get("drive_target")
            if req.get("drive_delivery") and drive_target is None:
                policy = _assert_job_policy_active(config, record)
                drive_target = _create_independent_drive_folder(
                    config,
                    policy,
                    req["drive_delivery"]["subdir_name"],
                    job_id,
                    config.ws_config,
                )
                with rw._file_lock(lpath):
                    record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
                    record["drive_target"] = drive_target
                    _sign_and_write_job(mpath, record, key)
                    rw._append_audit_chained(
                        apath,
                        key,
                        {
                            "at": _now_iso(),
                            "event": "job_drive_folder_created",
                            "job_id": job_id,
                            "full_prefix": drive_target["full_prefix"],
                            "target_folder_id": drive_target["target_folder_id"],
                        },
                    )

            # 1d. Write sealed job_contract alias (JOB_CONTRACT.json, INPUT_MANIFEST.json, TASK_BRIEF.md).
            input_manifest = {
                "job_id": job_id,
                "task_id": record["task_id"],
                "generated_at": _now_iso(),
                "total_staged_bytes": running_total[0],
                "entries": manifest_entries,
            }
            contract_dir = staged_inputs_root / "job_contract"
            rw._ensure_private_dir(contract_dir, create=True)
            (contract_dir / "JOB_CONTRACT.json").write_text(
                json.dumps(
                    {
                        "job_id": job_id,
                        "task_id": record["task_id"],
                        "policy_id": record["policy_id"],
                        "policy_sha256": record["policy_sha256"],
                        "contract_sha256": record["contract_sha256"],
                        "network_profile": req["network_profile"],
                        "allowed_domains": req["allowed_domains"],
                        "deliverables_dir": req["prompt"]["deliverables_dir"],
                        "drive_target_folder_id": (drive_target or {}).get("target_folder_id"),
                    },
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )
            (contract_dir / "INPUT_MANIFEST.json").write_text(
                json.dumps(input_manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            (contract_dir / "TASK_BRIEF.md").write_text(
                _render_task_brief(record, input_manifest),
                encoding="utf-8",
            )

            with rw._file_lock(lpath):
                record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
                record["state"] = "INPUTS_READY"
                record["input_manifest"] = input_manifest
                _sign_and_write_job(mpath, record, key)

            # 1e. Re-verify active policy + pinned sealed TLS CA digests, then register isolated workspace.
            policy = _assert_job_policy_active(config, record)
            ro_dirs = [f"job_contract={contract_dir}"]
            for alias in sorted(drive_aliases | set(local_aliases)):
                ro_dirs.append(f"{alias}={staged_inputs_root / alias}")
            ro_git_exports: list[str] = []
            for gitem in req.get("git_exports") or []:
                spec = f"{gitem['alias']}={gitem['repo']}@{gitem['ref']}"
                if gitem.get("subpath"):
                    spec += f":{gitem['subpath']}"
                ro_git_exports.append(spec)

            parent_grant = _resolve_policy_drive_grant_effective(config, policy, require_active=False) or {}
            trusted_cas: list[str] = []
            for ca_rec in policy.get("trusted_tls_ca_files") or []:
                ca_p = Path(str(ca_rec["path"]))
                try:
                    live_ca = rw.validate_trusted_tls_ca_file(ca_p)
                except rw.WorkspaceError as exc:
                    raise JobError("INVALID_TLS_CA", exc.reason) from exc
                if live_ca["sha256"] != ca_rec.get("sha256"):
                    raise JobError(
                        "TLS_CA_TAMPERED",
                        f"sealed TLS CA digest changed since policy registration: {ca_p}",
                    )
                trusted_cas.append(str(ca_p))

            drive_auth_ref: dict[str, Any] | None = None
            if drive_target:
                drive_auth_ref = {
                    "kind": POLICY_CONTRACT,
                    "policy_id": record["policy_id"],
                    "policy_sha256": record["policy_sha256"],
                    "jobs_state_root": str(config.state_root),
                }

            ws_id = f"rws-{job_id[:36]}-{secrets.token_hex(3)}"
            try:
                reg_res = rw.register_workspace(
                    config=config.ws_config,
                    workspace_id=ws_id,
                    name=job_id[:24],
                    client_id=req["client_id"],
                    readonly_dirs=ro_dirs,
                    readonly_git_exports=ro_git_exports,
                    network_profile=req["network_profile"],
                    allow_domains=list(req["allowed_domains"]),
                    trusted_tls_ca_paths=trusted_cas,
                    readonly_max_file_bytes=max_ro_file,
                    readonly_max_total_bytes=max_ro_total,
                    egress_max_response_bytes=int(quotas["egress_max_response_bytes"]),
                    drive_grant_prefix=(drive_target or {}).get("full_prefix"),
                    drive_folder_id=(drive_target or {}).get("target_folder_id"),
                    drive_max_file_bytes=int(parent_grant.get("max_file_bytes", rw.DEFAULT_MAX_FILE_BYTES)),
                    drive_max_total_bytes=int(parent_grant.get("max_total_bytes", rw.DEFAULT_MAX_TOTAL_BYTES)),
                    drive_authority_ref=drive_auth_ref,
                    memory_bytes=int(quotas["memory_bytes"]),
                )
            except rw.WorkspaceError as exc:
                raise JobError(exc.code, exc.reason) from exc

            ws_rec = reg_res["workspace"]
            # Clean temporary staging copy now that workspace holds its own sealed 0400/0500 snapshot.
            shutil.rmtree(staging_job_dir, ignore_errors=True)

            with rw._file_lock(lpath):
                record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
                record["state"] = "WORKSPACE_REGISTERED"
                record["workspace_id"] = ws_rec["workspace_id"]
                record["workspace_grant_sha256"] = ws_rec["grant_sha256"]
                _sign_and_write_job(mpath, record, key)
                rw._append_audit_chained(
                    apath,
                    key,
                    {
                        "at": _now_iso(),
                        "event": "job_workspace_registered",
                        "job_id": job_id,
                        "workspace_id": ws_rec["workspace_id"],
                        "grant_sha256": ws_rec["grant_sha256"],
                    },
                )

        # Phase 2: WORKSPACE_REGISTERED -> PREFLIGHT_PASSED
        if record["state"] == "WORKSPACE_REGISTERED":
            _assert_job_policy_active(config, record)
            assert record["workspace_id"] is not None
            preflight_report = _run_sandbox_preflight(
                config,
                record["workspace_id"],
                record["request"]["preflight"],
                record["request"]["prompt"]["deliverables_dir"],
            )
            with rw._file_lock(lpath):
                record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
                record["state"] = "PREFLIGHT_PASSED"
                record["preflight_report"] = preflight_report
                _sign_and_write_job(mpath, record, key)
                rw._append_audit_chained(
                    apath,
                    key,
                    {
                        "at": _now_iso(),
                        "event": "job_preflight_passed",
                        "job_id": job_id,
                        "workspace_id": record["workspace_id"],
                    },
                )

        # Phase 3: PREFLIGHT_PASSED -> RESEARCHING -> RESEARCH_FINISHED
        if record["state"] in {"PREFLIGHT_PASSED", "RESEARCHING"}:
            _assert_job_policy_active(config, record)
            assert record["workspace_id"] is not None
            ws_rec, _wk, _wmp, _wap, _wlp = rw.load_and_verify_workspace(
                config.ws_config, record["workspace_id"], verify_readonly_snapshot=True
            )
            work_dir = Path(ws_rec["work_dir"])
            req = record["request"]
            quotas = req["quotas"]
            max_segments = int(quotas["max_segments"])
            if max_segments_override is not None:
                ov = _require_int(max_segments_override, field_name="max_segments", code="INVALID_REQUEST")
                if ov < 1 or ov > max_segments:
                    raise JobError(
                        "POLICY_QUOTA_EXCEEDED",
                        f"--max-segments={ov} exceeds job quota {max_segments}",
                    )
                max_segments = ov
            max_retries = int(quotas["max_retries"])
            seg_timeout = int(quotas["segment_timeout_seconds"])

            with rw._file_lock(lpath):
                record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
                record["state"] = "RESEARCHING"
                _sign_and_write_job(mpath, record, key)

            seg_idx = len(record.get("segments") or [])
            retries = int(record.get("retry_count", 0))
            finished = False
            while seg_idx < max_segments:
                # Re-verify signed policy is still ACTIVE before every segment launch!
                _assert_job_policy_active(config, record)
                seg_idx += 1
                checkpoint = _read_optional_work_json(work_dir, ".job_checkpoint.json")
                worker_prompt = _build_worker_prompt(record, seg_idx, checkpoint)
                started_at = _now_iso()
                rc, stdout_txt, stderr_txt = _invoke_isolated_segment(
                    config,
                    client_id=req["client_id"],
                    workspace_id=record["workspace_id"],
                    job_id=job_id,
                    segment_index=seg_idx,
                    prompt_text=worker_prompt,
                    model=req["prompt"].get("model"),
                    effort=req["prompt"].get("effort"),
                    timeout_seconds=seg_timeout,
                )
                finished_at = _now_iso()
                agy_meta: dict[str, Any] | None = None
                for line in reversed(stdout_txt.splitlines()):
                    s = line.strip()
                    if s.startswith("{") and s.endswith("}"):
                        with suppress(json.JSONDecodeError):
                            parsed = json.loads(s)
                            if isinstance(parsed, dict) and "status" in parsed:
                                agy_meta = {
                                    "conversation_id": parsed.get("conversation_id"),
                                    "status": parsed.get("status"),
                                    "duration_seconds": parsed.get("duration_seconds"),
                                    "num_turns": parsed.get("num_turns"),
                                    "usage": parsed.get("usage"),
                                }
                                break
                seg_summary = {
                    "segment_index": seg_idx,
                    "started_at": started_at,
                    "finished_at": finished_at,
                    "exit_code": rc,
                    "agy": agy_meta,
                    "stderr_tail": stderr_txt[-400:] if stderr_txt else "",
                }

                # Ensure workspace has zero residual active session/execution after segment exit.
                ws_after = rw.inspect_workspace(config.ws_config, record["workspace_id"])["workspace"]
                if ws_after.get("active_session") is not None or ws_after.get("active_execution") is not None:
                    rw.recover_workspace(config.ws_config, record["workspace_id"])

                job_result = _read_optional_work_json(work_dir, "JOB_RESULT.json")
                checkpoint_after = _read_optional_work_json(work_dir, ".job_checkpoint.json")

                with rw._file_lock(lpath):
                    record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
                    record["segments"].append(seg_summary)
                    _sign_and_write_job(mpath, record, key)
                    rw._append_audit_chained(
                        apath,
                        key,
                        {
                            "at": finished_at,
                            "event": "job_segment_finished",
                            "job_id": job_id,
                            "segment_index": seg_idx,
                            "exit_code": rc,
                            "has_job_result": job_result is not None,
                        },
                    )

                if rc == 0:
                    if job_result is not None and str(job_result.get("status") or "").upper() in {
                        "COMPLETE",
                        "PARTIAL",
                        "BLOCKED",
                    }:
                        if not (checkpoint_after and checkpoint_after.get("needs_continuation") is True):
                            finished = True
                            break
                    elif checkpoint_after and checkpoint_after.get("needs_continuation") is True:
                        continue
                    else:
                        # Worker exited 0 without explicit continuation flag: check deliverables presence.
                        dlv_path = work_dir / req["prompt"]["deliverables_dir"]
                        try:
                            rw._assert_no_symlink_components(dlv_path)
                            has_files = (
                                not dlv_path.is_symlink()
                                and dlv_path.is_dir()
                                and any(not p.is_symlink() and p.is_file() for p in dlv_path.rglob("*"))
                            )
                        except rw.WorkspaceError:
                            has_files = False
                        if has_files:
                            finished = True
                            break
                        if retries < max_retries:
                            retries += 1
                            with rw._file_lock(lpath):
                                record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
                                record["retry_count"] = retries
                                _sign_and_write_job(mpath, record, key)
                            continue
                        break
                else:
                    if retries < max_retries:
                        retries += 1
                        with rw._file_lock(lpath):
                            record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
                            record["retry_count"] = retries
                            _sign_and_write_job(mpath, record, key)
                        continue
                    raise JobError(
                        "RESEARCH_EXECUTION_FAILED",
                        f"isolated research agent exited rc={rc} after {retries} retries",
                    )

            job_result_final = _sanitize_job_result(_read_optional_work_json(work_dir, "JOB_RESULT.json"))
            if job_result_final is not None:
                outcome = str(job_result_final.get("status") or "COMPLETE").upper()
            elif finished:
                outcome = "COMPLETED_WITHOUT_RESULT_JSON"
            else:
                outcome = "MAX_SEGMENTS_REACHED"

            with rw._file_lock(lpath):
                record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
                record["state"] = "RESEARCH_FINISHED"
                record["research_outcome"] = outcome
                record["job_result"] = job_result_final
                _sign_and_write_job(mpath, record, key)
                rw._append_audit_chained(
                    apath,
                    key,
                    {
                        "at": _now_iso(),
                        "event": "job_research_finished",
                        "job_id": job_id,
                        "research_outcome": outcome,
                        "segments_used": len(record["segments"]),
                    },
                )

        # Phase 4: RESEARCH_FINISHED / DELIVERY_FAILED -> DELIVERING -> VERIFIED_DELIVERED
        if (
            not no_deliver
            and record["state"] in {"RESEARCH_FINISHED", "DELIVERY_FAILED"}
            and record["request"].get("drive_delivery") is not None
        ):
            record = _deliver_job_artifacts(config, record, key, mpath, apath, lpath)

        return {"ok": True, "command": "job run", "job": record}
    except (JobError, rw.WorkspaceError, subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as exc:
        err_code = exc.code if isinstance(exc, (JobError, rw.WorkspaceError)) else "JOB_RUNTIME_ERROR"
        err_reason = exc.reason if isinstance(exc, (JobError, rw.WorkspaceError)) else str(exc)
        with suppress(Exception), rw._file_lock(lpath):
            cur, key_l, mp_l, ap_l, _lp = _load_and_verify_job(config, job_id)
            if cur["state"] not in {"DELIVERY_FAILED", "VERIFIED_DELIVERED", "CANCELLED"}:
                cur["state"] = "FAILED"
            cur["last_error"] = {"code": err_code, "reason": err_reason}
            _sign_and_write_job(mp_l, cur, key_l)
            rw._append_audit_chained(
                ap_l,
                key_l,
                {"at": _now_iso(), "event": "job_failed", "job_id": job_id, "code": err_code, "reason": err_reason},
            )
        if isinstance(exc, JobError):
            raise
        raise JobError(err_code, err_reason) from exc
    finally:
        with suppress(OSError):
            shutil.rmtree(staging_job_dir, ignore_errors=True)
        with suppress(Exception), rw._file_lock(lpath):
            cur, key_l, mp_l, _ap, _lp = _load_and_verify_job(config, job_id)
            cur_orch = cur.get("active_orchestrator")
            if (
                claimed_identity is not None
                and isinstance(cur_orch, dict)
                and cur_orch.get("pid") == claimed_identity.get("pid")
                and cur_orch.get("boot_id") == claimed_identity.get("boot_id")
                and cur_orch.get("start_ticks") == claimed_identity.get("start_ticks")
            ):
                cur["active_orchestrator"] = None
                _sign_and_write_job(mp_l, cur, key_l)


def _load_optional_job_policy(config: JobStorageConfig, policy_id: str) -> dict[str, Any] | None:
    """Load and verify a job's policy, tolerating only POLICY_NOT_FOUND (never swallowing tamper/corrupt)."""
    try:
        pol, _pk = _load_and_verify_policy(config, policy_id)
        return pol
    except JobError as exc:
        if exc.code == "POLICY_NOT_FOUND":
            return None
        raise


def recover_job(
    config: JobStorageConfig,
    job_id: str,
    *,
    resume: bool = False,
    deliver: bool = False,
    max_segments_override: int | None = None,
) -> dict[str, Any]:
    """Reconcile a crashed/interrupted Research Job without expanding original grant or duplicating live processes."""
    caller = _get_caller_context(config)
    _jdir, _mpath, _apath, lpath = _job_paths(config.state_root, job_id)

    # Phase 1: lock job, verify caller & liveness, determine whether workspace needs recovery.
    needs_ws_recovery = False
    workspace_id: str | None = None
    expected_version = 0
    with rw._file_lock(lpath):
        record, _key, _mpath_l, _apath_l, _lp = _load_and_verify_job(config, job_id)
        policy_opt = _load_optional_job_policy(config, record["policy_id"])
        _assert_caller_authorized_for_job(caller, policy=policy_opt, task_id=record["task_id"], action="recover")
        if record["state"] == "CANCELLED":
            raise JobError("JOB_CANCELLED", f"cancelled job {job_id!r} cannot be recovered")
        active_orch = record.get("active_orchestrator")
        if active_orch is not None and rw.is_process_identity_alive(active_orch):
            raise JobError(
                "JOB_ACTIVE_PROCESS_ALIVE",
                f"cannot recover job {job_id!r}: orchestrator pid={active_orch.get('pid')} is still alive",
            )
        workspace_id = record.get("workspace_id")
        if workspace_id:
            try:
                ws_info = rw.inspect_workspace(config.ws_config, workspace_id)
                ws_rec = ws_info["workspace"]
                if ws_rec.get("grant_sha256") != record.get("workspace_grant_sha256"):
                    raise JobError("GRANT_MISMATCH", "workspace grant_sha256 disagrees with pinned job record")
                for field_name, proc_key in (
                    ("active_session", "client_process"),
                    ("active_session", "launcher_process"),
                    ("active_execution", "child_process"),
                    ("active_execution", "owner_process"),
                    ("active_delivery", "owner_process"),
                ):
                    slot = ws_rec.get(field_name)
                    if isinstance(slot, dict) and rw.is_process_identity_alive(slot.get(proc_key)):
                        raise JobError(
                            "JOB_ACTIVE_PROCESS_ALIVE",
                            f"cannot recover job {job_id!r}: workspace {field_name}.{proc_key} process is still alive",
                        )
                needs_ws_recovery = (
                    ws_rec.get("active_session") is not None
                    or ws_rec.get("active_execution") is not None
                    or ws_rec.get("active_delivery") is not None
                )
            except rw.WorkspaceError as exc:
                raise JobError(exc.code, exc.reason) from exc
        expected_version = int(record.get("record_version", 0))

    # Phase 2: recover workspace OUTSIDE job.lock (prevents cross-subsystem nested lock inversion).
    ws_recovery: dict[str, Any] | None = None
    if workspace_id and needs_ws_recovery:
        try:
            ws_recovery = rw.recover_workspace(config.ws_config, workspace_id)
        except rw.WorkspaceError as exc:
            raise JobError(exc.code, exc.reason) from exc

    # Phase 3: re-acquire job.lock with CAS on record_version and restore last verified checkpoint.
    with rw._file_lock(lpath):
        record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
        if int(record.get("record_version", 0)) != expected_version:
            raise JobError("JOB_STATE_CONFLICT", f"job {job_id!r} changed concurrently during recovery; retry")
        record["active_orchestrator"] = None
        if record["state"] in {"PREPARING", "INPUTS_READY", "FAILED"} and not workspace_id:
            record["state"] = "SUBMITTED"
        elif record["state"] in {"RESEARCHING", "FAILED"} and workspace_id:
            record["state"] = "PREFLIGHT_PASSED" if record.get("preflight_report") else "WORKSPACE_REGISTERED"
        elif record["state"] == "DELIVERING":
            record["state"] = "DELIVERY_FAILED"
            if record.get("delivery_status") == "UPLOADING" and isinstance(record.get("dry_run_receipt"), dict):
                record["delivery_status"] = "PARTIAL_INTERRUPTED"
            else:
                record["delivery_status"] = "DRY_RUN_FAILED"
        record["last_error"] = None
        _sign_and_write_job(mpath, record, key)
        rw._append_audit_chained(
            apath,
            key,
            {
                "at": _now_iso(),
                "event": "job_recovered",
                "job_id": job_id,
                "restored_state": record["state"],
                "workspace_recovered": ws_recovery is not None,
            },
        )

    if deliver and not resume and record["state"] not in {"RESEARCH_FINISHED", "DELIVERY_FAILED"}:
        raise JobError(
            "JOB_NOT_READY_FOR_DELIVERY",
            f"job {job_id!r} is in state {record['state']!r}; pass --resume to continue research before delivery",
        )
    if resume or deliver:
        _assert_job_policy_active(config, record)
        run_res = run_job(
            config,
            job_id,
            no_deliver=False,
            max_segments_override=max_segments_override,
        )
        return {
            "ok": True,
            "command": "job recover",
            "workspace_recovery": ws_recovery,
            "resumed": True,
            "job": run_res["job"],
        }
    return {
        "ok": True,
        "command": "job recover",
        "workspace_recovery": ws_recovery,
        "resumed": False,
        "job": record,
    }


def cancel_job(config: JobStorageConfig, job_id: str, *, reason: str = "") -> dict[str, Any]:
    caller = _get_caller_context(config)
    _jdir, _mpath, _apath, lpath = _job_paths(config.state_root, job_id)
    with rw._file_lock(lpath):
        record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
        policy_opt = _load_optional_job_policy(config, record["policy_id"])
        _assert_caller_authorized_for_job(caller, policy=policy_opt, task_id=record["task_id"], action="cancel")
        if record["state"] == "VERIFIED_DELIVERED":
            raise JobError("JOB_ALREADY_DELIVERED", f"job {job_id!r} is already VERIFIED_DELIVERED and cannot be cancelled")
        active_orch = record.get("active_orchestrator")
        if active_orch is not None and rw.is_process_identity_alive(active_orch):
            raise JobError(
                "JOB_ACTIVE_PROCESS_ALIVE",
                f"orchestrator pid={active_orch.get('pid')} is still running; wait for exit or terminate externally then recover/cancel",
            )
        workspace_id = record.get("workspace_id")
        if workspace_id:
            with suppress(rw.WorkspaceError):
                ws_rec = rw.inspect_workspace(config.ws_config, workspace_id)["workspace"]
                for field_name, proc_key in (
                    ("active_session", "client_process"),
                    ("active_session", "launcher_process"),
                    ("active_execution", "child_process"),
                    ("active_execution", "owner_process"),
                    ("active_delivery", "owner_process"),
                ):
                    slot = ws_rec.get(field_name)
                    if isinstance(slot, dict) and rw.is_process_identity_alive(slot.get(proc_key)):
                        raise JobError(
                            "JOB_ACTIVE_PROCESS_ALIVE",
                            f"cannot cancel job {job_id!r}: workspace {field_name}.{proc_key} process is still alive",
                        )
        record["state"] = "CANCELLED"
        record["cancel_reason"] = reason[:200]
        record["active_orchestrator"] = None
        _sign_and_write_job(mpath, record, key)
        rw._append_audit_chained(
            apath,
            key,
            {"at": _now_iso(), "event": "job_cancelled", "job_id": job_id, "reason": reason[:200]},
        )
    return {"ok": True, "command": "job cancel", "job": record}


def status_job(config: JobStorageConfig, job_id: str, *, verbose: bool = False) -> dict[str, Any]:
    caller = _get_caller_context(config)
    record, _key, _mp, _ap, _lp = _load_and_verify_job(config, job_id)
    policy_opt = _load_optional_job_policy(config, record["policy_id"])
    _assert_caller_authorized_for_job(caller, policy=policy_opt, task_id=record["task_id"], action="inspect status of")
    orch = record.get("active_orchestrator")
    orch_alive = bool(orch and rw.is_process_identity_alive(orch))
    summary = {
        "job_id": record["job_id"],
        "task_id": record["task_id"],
        "policy_id": record["policy_id"],
        "revision": record["revision"],
        "state": record["state"],
        "workspace_id": record.get("workspace_id"),
        "orchestrator_alive": orch_alive,
        "segments_completed": len(record.get("segments") or []),
        "retry_count": record.get("retry_count", 0),
        "research_outcome": record.get("research_outcome"),
        "delivery_status": record.get("delivery_status"),
        "drive_folder_id": (record.get("drive_target") or {}).get("target_folder_id"),
        "drive_folder_url": (record.get("drive_target") or {}).get("folder_url"),
        "human_intervention_counters": record.get("human_intervention_counters"),
        "last_error": record.get("last_error"),
        "updated_at": record.get("updated_at"),
    }
    out: dict[str, Any] = {"ok": True, "command": "job status", "status": summary}
    if verbose:
        out["job"] = record
    return out


def result_job(config: JobStorageConfig, job_id: str) -> dict[str, Any]:
    caller = _get_caller_context(config)
    record, _key, _mp, _ap, _lp = _load_and_verify_job(config, job_id)
    policy_opt = _load_optional_job_policy(config, record["policy_id"])
    _assert_caller_authorized_for_job(caller, policy=policy_opt, task_id=record["task_id"], action="read result of")
    drive_target = record.get("drive_target") or {}
    dlv_receipt = record.get("delivery_receipt") or {}
    verified_files = dlv_receipt.get("verified_files") or []
    return {
        "ok": True,
        "command": "job result",
        "result": {
            "job_id": record["job_id"],
            "task_id": record["task_id"],
            "policy_id": record["policy_id"],
            "revision": record["revision"],
            "contract_sha256": record["contract_sha256"],
            "workflow_state": record["state"],
            "workspace_id": record.get("workspace_id"),
            "workspace_grant_sha256": record.get("workspace_grant_sha256"),
            "preflight_ok": bool((record.get("preflight_report") or {}).get("ok")),
            "segments_completed": len(record.get("segments") or []),
            "retry_count": record.get("retry_count", 0),
            "research_outcome": record.get("research_outcome"),
            "job_result": record.get("job_result"),
            "delivery_status": record.get("delivery_status"),
            "drive_prefix": drive_target.get("full_prefix"),
            "drive_folder_id": drive_target.get("target_folder_id"),
            "drive_folder_url": drive_target.get("folder_url"),
            "verified_files_count": len(verified_files),
            "verified_files": [
                {
                    "relative_path": f.get("relative_path"),
                    "bytes": f.get("bytes"),
                    "sha256": f.get("sha256"),
                    "md5": f.get("md5"),
                    "remote_id": f.get("remote_id"),
                }
                for f in verified_files
            ],
            "human_intervention_counters": record.get("human_intervention_counters"),
            "business_adjudication_status": "PENDING_BUSINESS_OWNER_REVIEW",
            "last_error": record.get("last_error"),
        },
    }


def list_jobs(
    config: JobStorageConfig,
    *,
    task_id: str | None = None,
    policy_id: str | None = None,
    state: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    caller = _get_caller_context(config)
    if caller.get("task_id"):
        if task_id and task_id != caller["task_id"]:
            raise JobError(
                "CALLER_TASK_SCOPE_DENIED",
                f"canonical-readonly session bound to task {caller['task_id']!r} cannot list jobs for task {task_id!r}",
            )
        task_id = str(caller["task_id"])
    policy_cache: dict[str, dict[str, Any] | None] = {}
    if caller.get("mode") == "canonical-readonly" and policy_id:
        pol_explicit = _load_optional_job_policy(config, policy_id)
        policy_cache[policy_id] = pol_explicit
        if pol_explicit is not None:
            _assert_caller_authorized_for_job(caller, policy=pol_explicit, action="list jobs under")
    _ensure_jobs_dirs(config)
    jobs_root = config.state_root / "jobs"
    rows: list[dict[str, Any]] = []
    for child in sorted(jobs_root.iterdir()):
        if not child.is_dir() or child.is_symlink() or not (child / "manifest.json").is_file():
            continue
        try:
            rec, _k, _mp, _ap, _lp = _load_and_verify_job(config, child.name)
        except JobError:
            continue
        if task_id and rec.get("task_id") != task_id:
            continue
        if policy_id and rec.get("policy_id") != policy_id:
            continue
        if state and rec.get("state") != state:
            continue
        if caller.get("mode") == "canonical-readonly":
            rec_pid = str(rec.get("policy_id") or "")
            if rec_pid not in policy_cache:
                policy_cache[rec_pid] = _load_optional_job_policy(config, rec_pid)
            rec_pol = policy_cache[rec_pid]
            if rec_pol is not None:
                try:
                    _assert_caller_authorized_for_job(caller, policy=rec_pol, task_id=rec.get("task_id"), action="list")
                except JobError as exc:
                    if exc.code in {"POLICY_CALLER_DENIED", "CALLER_TASK_SCOPE_DENIED"}:
                        continue
                    raise
        rows.append(
            {
                "job_id": rec["job_id"],
                "task_id": rec["task_id"],
                "policy_id": rec["policy_id"],
                "revision": rec["revision"],
                "state": rec["state"],
                "research_outcome": rec.get("research_outcome"),
                "delivery_status": rec.get("delivery_status"),
                "drive_folder_url": (rec.get("drive_target") or {}).get("folder_url"),
                "updated_at": rec.get("updated_at"),
            }
        )
    rows.sort(key=lambda r: str(r.get("updated_at") or ""), reverse=True)
    return {"ok": True, "command": "job list", "jobs": rows[: max(1, int(limit))]}


# ---------------------------------------------------------------------------
# Strict canonical-readonly Host-Execution Decoupling (Fixed Job Dispatcher)
# ---------------------------------------------------------------------------


def _dispatch_trigger_path(state_root: Path) -> Path:
    return state_root / "jobs" / ".dispatch-trigger"


def _is_host_dispatcher_active(config: JobStorageConfig) -> bool:
    if config.host_dispatcher_active_check is not None:
        return bool(config.host_dispatcher_active_check())
    if config.state_root.resolve(strict=False) != default_jobs_state_root():
        return False
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return False
    try:
        proc = subprocess.run(
            [systemctl, "--user", "is-active", DISPATCHER_PATH_UNIT],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and proc.stdout.strip() == "active"


def _unit_escape_path(path: Path) -> str:
    value = str(path)
    if not path.is_absolute() or any(ch in value for ch in ("\n", "\r", "\x00")):
        raise JobError("INVALID_UNIT_PATH", f"invalid systemd unit path: {path!r}")
    return value.replace("%", "%%")


def _unit_quote_arg(value: str) -> str:
    if any(ch in value for ch in ("\n", "\r", "\x00")):
        raise JobError("INVALID_UNIT_ARG", f"invalid systemd unit arg: {value!r}")
    return (
        '"'
        + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
        + '"'
    )


def request_host_dispatch(
    config: JobStorageConfig,
    job_id: str,
    *,
    no_deliver: bool = False,
    max_segments: int | None = None,
    wait: bool = False,
) -> dict[str, Any]:
    """Request host-worker execution for an HMAC-signed Research Job without running inside AGY sandbox."""
    caller = _get_caller_context(config)
    _jdir, _mpath, _apath, lpath = _job_paths(config.state_root, job_id)
    _ensure_jobs_dirs(config)
    reg_lock = config.state_root / "jobs" / "registry.lock"
    now = _now_iso()

    with rw._file_lock(reg_lock), rw._file_lock(lpath):
        record, key, mpath, apath, _lp = _load_and_verify_job(config, job_id)
        if record["state"] == "CANCELLED":
            raise JobError("JOB_CANCELLED", f"job {job_id!r} is CANCELLED")
        policy = _assert_job_policy_active(config, record)
        _assert_caller_authorized_for_job(caller, policy=policy, task_id=record["task_id"], action="run")
        if record["state"] == "VERIFIED_DELIVERED":
            return {
                "ok": True,
                "command": "job dispatch-request",
                "already_delivered": True,
                "dispatched_to_host_worker": False,
                "job": record,
            }
        _require_job_executor(config, record)
        active_orch = record.get("active_orchestrator")
        if active_orch is not None:
            if rw.is_process_identity_alive(active_orch):
                raise JobError(
                    "JOB_ACTIVE_PROCESS_ALIVE",
                    f"job {job_id!r} already has a live orchestrator (pid={active_orch.get('pid')})",
                )
            raise JobError(
                "JOB_RECOVERY_REQUIRED",
                f"job {job_id!r} had an interrupted orchestrator; run `research-workspace job recover --job-id {job_id}` first",
            )
        if record["state"] != "SUBMITTED":
            raise JobError(
                "JOB_NOT_DISPATCHABLE",
                f"job {job_id!r} is in state {record['state']!r}; only SUBMITTED jobs can be host-dispatched",
            )
        record["host_dispatch"] = {
            "state": "PENDING",
            "requested": True,
            "requested_at": now,
            "requested_by_mode": caller["mode"],
            "requested_by_session": caller.get("session_id"),
            "no_deliver": bool(no_deliver),
            "max_segments": int(max_segments) if max_segments is not None else None,
            "claim_owner_process": None,
            "claimed_at": None,
            "completed_at": None,
            "last_error": None,
        }
        _sign_and_write_job(mpath, record, key)
        rw._append_audit_chained(
            apath,
            key,
            {
                "at": now,
                "event": "job_host_dispatch_requested",
                "job_id": job_id,
                "caller_mode": caller["mode"],
                "caller_session": caller.get("session_id"),
                "no_deliver": bool(no_deliver),
            },
        )
        rw._atomic_write_json(
            _dispatch_trigger_path(config.state_root),
            {"job_id": job_id, "at": now, "nonce": secrets.token_hex(6)},
        )

    wait_completed = False
    latest = record
    if wait:
        deadline = time.monotonic() + max(0.1, float(config.host_dispatch_wait_timeout_seconds))
        interval = max(0.05, float(config.host_dispatch_poll_interval_seconds))
        while time.monotonic() < deadline:
            latest, _k2, _mp2, _ap2, _lp2 = _load_and_verify_job(config, job_id)
            if latest["state"] in TERMINAL_DISPATCH_STATES:
                wait_completed = True
                break
            time.sleep(interval)

    return {
        "ok": True,
        "command": "job dispatch-request",
        "dispatched_to_host_worker": True,
        "execution_mode": "host_dispatcher_decoupled",
        "wait_completed": wait_completed,
        "job": latest,
    }


def dispatch_pending_jobs(
    config: JobStorageConfig,
    *,
    max_jobs: int = 8,
    job_id: str | None = None,
) -> dict[str, Any]:
    """Host-trusted worker advancing pending/crashed SUBMITTED jobs with crash-safe one-by-one claim.

    Never batch-clears ``requested`` before execution: each job is atomically claimed with
    ``host_dispatch.state = "CLAIMED"`` + kernel ``/proc`` ``claim_owner_process`` and immediately
    executed; if a prior dispatcher crashed mid-claim, liveness checks detect the dead PID and
    safely take over recovery while still refusing live concurrent dispatchers.
    """
    _assert_trusted_policy_admin_caller(config)
    _ensure_jobs_dirs(config)
    dispatcher_ident = rw.current_process_identity()
    jobs_root = config.state_root / "jobs"
    limit = max(1, min(64, int(max_jobs)))

    entries = (
        [_job_paths(config.state_root, job_id)[0]]
        if job_id is not None
        else sorted(jobs_root.iterdir())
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
        jid = child.name
        _jd, _mp, _ap, lpath = _job_paths(config.state_root, jid)

        claimed = False
        reclaimed_from_crash = False
        no_deliver = False
        max_seg: int | None = None

        with rw._file_lock(lpath):
            try:
                rec2, key2, mpath2, apath2, _lp2 = _load_and_verify_job(config, jid)
            except JobError:
                continue
            hd2 = rec2.get("host_dispatch")
            if rec2.get("state") != "SUBMITTED" or not isinstance(hd2, dict):
                continue
            if rec2.get("active_orchestrator") is not None:
                if rw.is_process_identity_alive(rec2.get("active_orchestrator")):
                    skipped_live.append(jid)
                continue

            hd_state = str(hd2.get("state") or "")
            is_pending = hd_state == "PENDING" or (
                hd2.get("requested") is True and hd_state not in {"CLAIMED", "COMPLETED", "FAILED"}
            )
            is_claimed = hd_state == "CLAIMED"
            if not is_pending and not is_claimed:
                continue

            if is_claimed:
                if rw.is_process_identity_alive(hd2.get("claim_owner_process")):
                    skipped_live.append(jid)
                    continue
                reclaimed_from_crash = True

            now = _now_iso()
            new_hd = dict(hd2)
            new_hd["state"] = "CLAIMED"
            new_hd["requested"] = True
            new_hd["claimed_at"] = now
            new_hd["claim_owner_process"] = dispatcher_ident
            new_hd["reclaimed_from_crash"] = reclaimed_from_crash
            rec2["host_dispatch"] = new_hd
            _sign_and_write_job(mpath2, rec2, key2)
            rw._append_audit_chained(
                apath2,
                key2,
                {
                    "at": now,
                    "event": "job_host_dispatch_reclaimed" if reclaimed_from_crash else "job_host_dispatch_claimed",
                    "job_id": jid,
                    "dispatcher_pid": dispatcher_ident["pid"],
                },
            )
            no_deliver = bool(new_hd.get("no_deliver"))
            max_seg = new_hd.get("max_segments") if isinstance(new_hd.get("max_segments"), int) else None
            claimed = True

        if not claimed:
            continue
        processed += 1

        try:
            res = run_job(config, jid, no_deliver=no_deliver, max_segments_override=max_seg)
            with rw._file_lock(lpath):
                fin_rec, fin_key, fin_mp, fin_ap, _flp = _load_and_verify_job(config, jid)
                fin_hd = dict(fin_rec.get("host_dispatch") or {})
                fin_hd["state"] = "COMPLETED"
                fin_hd["requested"] = False
                fin_hd["claim_owner_process"] = None
                fin_hd["completed_at"] = _now_iso()
                fin_hd["last_error"] = None
                fin_rec["host_dispatch"] = fin_hd
                _sign_and_write_job(fin_mp, fin_rec, fin_key)
                rw._append_audit_chained(
                    fin_ap,
                    fin_key,
                    {
                        "at": _now_iso(),
                        "event": "job_host_dispatch_completed",
                        "job_id": jid,
                        "state": res["job"]["state"],
                    },
                )
            dispatched.append(
                {
                    "job_id": jid,
                    "state": res["job"]["state"],
                    "delivery_status": res["job"].get("delivery_status"),
                    "reclaimed_from_crash": reclaimed_from_crash,
                }
            )
        except (JobError, rw.WorkspaceError) as exc:
            with rw._file_lock(lpath), suppress(JobError):
                err_rec, err_key, err_mp, err_ap, _elp = _load_and_verify_job(config, jid)
                err_hd = dict(err_rec.get("host_dispatch") or {})
                err_hd["state"] = "FAILED"
                err_hd["requested"] = False
                err_hd["claim_owner_process"] = None
                err_hd["last_error"] = {"code": exc.code, "reason": exc.reason}
                err_rec["host_dispatch"] = err_hd
                _sign_and_write_job(err_mp, err_rec, err_key)
                rw._append_audit_chained(
                    err_ap,
                    err_key,
                    {
                        "at": _now_iso(),
                        "event": "job_host_dispatch_failed",
                        "job_id": jid,
                        "code": exc.code,
                        "reason": exc.reason[:240],
                    },
                )
            failed.append({"job_id": jid, "code": exc.code, "reason": exc.reason})

    return {
        "ok": True,
        "command": "job dispatch-pending",
        "dispatched_count": len(dispatched),
        "failed_count": len(failed),
        "skipped_live_count": len(skipped_live),
        "dispatched": dispatched,
        "failed": failed,
        "skipped_live": skipped_live,
    }


def install_job_dispatcher(
    config: JobStorageConfig,
    *,
    unit_dir: Path | None = None,
    rw_bin: Path | None = None,
    agent_session_bin: Path | None = None,
    enable: bool = True,
) -> dict[str, Any]:
    """Host-trusted installer for unified least-privilege systemd user units watching Research Jobs & Deliveries."""
    _assert_trusted_policy_admin_caller(
        config, allow_agent_ancestor=(rw_bin is None and agent_session_bin is None and unit_dir is None)
    )
    _ensure_jobs_dirs(config)
    exe = (
        rw_bin.expanduser().resolve(strict=True)
        if rw_bin is not None
        else (Path.home() / ".local" / "bin" / "research-workspace").resolve(strict=True)
    )
    if not exe.is_file() or not os.access(exe, os.X_OK):
        raise JobError("RW_BIN_UNAVAILABLE", f"research-workspace executable unavailable: {exe}")

    if agent_session_bin is not None:
        as_exe = agent_session_bin.expanduser().resolve(strict=True)
    else:
        sibling_as = exe.parent / "agent-session"
        default_as = Path.home() / ".local" / "bin" / "agent-session"
        if sibling_as.is_file() and os.access(sibling_as, os.X_OK):
            as_exe = sibling_as.resolve(strict=True)
        elif default_as.is_file() and os.access(default_as, os.X_OK):
            as_exe = default_as.resolve(strict=True)
        else:
            as_exe = sibling_as

    from agent_toolchain import artifact_delivery as _ad

    gov_root = (
        config.governance_root
        or config.ws_config.governance_root
        or _ad.default_governance_root()
    ).resolve(strict=False)
    delivery_trigger = _ad._delivery_dispatch_trigger_path(gov_root)

    target_dir = (
        unit_dir.expanduser().resolve(strict=False)
        if unit_dir is not None
        else (Path.home() / ".config" / "systemd" / "user").resolve(strict=False)
    )
    target_dir.mkdir(parents=True, exist_ok=True)
    trigger = _dispatch_trigger_path(config.state_root.resolve(strict=False))

    path_unit = (
        f"{DISPATCHER_UNIT_MARKER}"
        "[Unit]\n"
        "Description=Agent Toolchain Research Jobs & Controlled Deliveries host dispatch trigger\n\n"
        "[Path]\n"
        f"PathChanged={_unit_escape_path(trigger)}\n"
        f"PathChanged={_unit_escape_path(delivery_trigger)}\n"
        f"Unit={DISPATCHER_SERVICE_UNIT}\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )
    exec_jobs_argv = " ".join(
        _unit_quote_arg(tok) for tok in (str(exe), "job", "dispatch-pending", "--json")
    )
    exec_deliveries_argv = " ".join(
        _unit_quote_arg(tok) for tok in (str(as_exe), "deliver", "dispatch-pending", "--json")
    )
    proxy_env = _dispatcher_proxy_environment()
    service_unit = (
        f"{DISPATCHER_UNIT_MARKER}"
        "[Unit]\n"
        "Description=Agent Toolchain Research Jobs & Controlled Deliveries fixed host dispatcher\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"{proxy_env}"
        f"ExecStart={exec_jobs_argv}\n"
        f"ExecStart={exec_deliveries_argv}\n"
        "UMask=0077\n"
    )
    fetch_path = "agent-toolchain-drive-fetch.path"
    fetch_service = "agent-toolchain-drive-fetch.service"
    pending = gov_root / "fetches" / "pending"
    fetch_command = " ".join(_unit_quote_arg(tok) for tok in (str(as_exe), "fetch", "dispatch-pending", "--json"))
    units = {
        fetch_path: (
            f"{DISPATCHER_UNIT_MARKER}[Unit]\nDescription=Watch pending Drive reads\n\n"
            f"[Path]\nPathExistsGlob={_unit_escape_path(pending)}/fetch-*.json\nUnit={fetch_service}\n\n"
            "[Install]\nWantedBy=default.target\n"
        ),
        fetch_service: (
            f"{DISPATCHER_UNIT_MARKER}[Unit]\nDescription=Fetch authorized Drive files\n\n"
            f"[Service]\nType=oneshot\n{proxy_env}ExecStart={fetch_command}\nUMask=0077\n"
        ),
        DISPATCHER_PATH_UNIT: path_unit,
        DISPATCHER_SERVICE_UNIT: service_unit,
    }

    backup_dir = config.state_root / "install-backups"
    backups: list[str] = []
    for name in units:
        upath = target_dir / name
        if upath.is_symlink() or (
            upath.exists() and not upath.read_text(encoding="utf-8").startswith(DISPATCHER_UNIT_MARKER)
        ):
            raise JobError("UNIT_NOT_OWNED", f"refusing to overwrite unowned or symlinked unit: {upath}")

    for name, body in units.items():
        upath = target_dir / name
        if upath.exists():
            prior = upath.read_bytes()
            backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            bpath = backup_dir / f"{name}-{hashlib.sha256(prior).hexdigest()[:12]}.bak"
            if not bpath.exists():
                bpath.write_bytes(prior)
                bpath.chmod(0o600)
            backups.append(str(bpath))
        tmp = upath.with_name(f".{name}.tmp-{secrets.token_hex(4)}")
        tmp.write_text(body, encoding="utf-8")
        tmp.chmod(0o644)
        os.replace(tmp, upath)

    if not trigger.exists():
        rw._atomic_write_json(trigger, {"initialized_at": _now_iso()})
    if not delivery_trigger.exists():
        rw._atomic_write_json(delivery_trigger, {"initialized_at": _now_iso()})

    systemd_activated = False
    real_user_dir = (Path.home() / ".config" / "systemd" / "user").resolve(strict=False)
    if enable and target_dir == real_user_dir:
        systemctl = shutil.which("systemctl")
        if not systemctl:
            raise JobError("SYSTEMCTL_UNAVAILABLE", "systemctl executable not found for dispatcher activation")
        subprocess.run([systemctl, "--user", "daemon-reload"], check=True, timeout=30)
        subprocess.run([systemctl, "--user", "enable", "--now", DISPATCHER_PATH_UNIT, fetch_path], check=True, timeout=30)
        systemd_activated = True

    return {
        "ok": True,
        "command": "job install-dispatcher",
        "unit_dir": str(target_dir),
        "units": [str(target_dir / name) for name in units],
        "trigger_path": str(trigger),
        "delivery_trigger_path": str(delivery_trigger),
        "rw_bin": str(exe),
        "agent_session_bin": str(as_exe),
        "backups": backups,
        "systemd_activated": systemd_activated,
    }


# ---------------------------------------------------------------------------
# CLI Registration & Dispatch (plugged into `research-workspace`)
# ---------------------------------------------------------------------------


def _read_user_json_file(raw_path: str, *, flag_name: str, error_code: str) -> dict[str, Any]:
    rpath = Path(os.path.expanduser(raw_path))
    if not rpath.is_absolute() or ".." in rpath.parts:
        raise JobError(error_code, f"{flag_name} must be a clean absolute JSON path: {raw_path!r}")
    if rpath.suffix != ".json":
        raise JobError(error_code, f"{flag_name} must have .json suffix")
    try:
        rw._assert_no_symlink_components(rpath)
        lst = rpath.lstat()
    except (OSError, rw.WorkspaceError) as exc:
        reason = exc.reason if isinstance(exc, rw.WorkspaceError) else str(exc)
        raise JobError(error_code, f"{flag_name} unavailable or symlinked: {reason}") from exc
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or lst.st_uid != os.getuid():
        raise JobError(error_code, f"{flag_name} must be a UID-owned regular non-symlink file: {raw_path!r}")
    if lst.st_size > MAX_REQUEST_JSON_BYTES:
        raise JobError(error_code, f"{flag_name} exceeds max JSON size ({lst.st_size} > {MAX_REQUEST_JSON_BYTES})")
    try:
        data = rw._read_json_safe(
            rpath,
            missing_code=error_code,
            unsafe_code=error_code,
            corrupt_code=error_code,
            require_mode_0600=False,
        )
    except rw.WorkspaceError as exc:
        raise JobError(error_code, exc.reason) from exc
    if not isinstance(data, dict):
        raise JobError(error_code, f"{flag_name} must contain a JSON object")
    return data


def _load_request_payload(request_file: str | None, request_b64: str | None) -> dict[str, Any]:
    if bool(request_file) == bool(request_b64):
        raise JobError("INVALID_REQUEST", "exactly one of --request-file or --request-b64 is required")
    if request_b64 is not None:
        if len(request_b64) > MAX_REQUEST_JSON_BYTES * 2:
            raise JobError("INVALID_REQUEST", "--request-b64 exceeds size limit")
        try:
            raw_bytes = base64.b64decode(request_b64.encode("ascii"), validate=True)
            data = json.loads(raw_bytes.decode("utf-8"))
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise JobError("INVALID_REQUEST", f"invalid --request-b64 JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise JobError("INVALID_REQUEST", "request payload must be a JSON object")
        return data
    assert request_file is not None
    return _read_user_json_file(request_file, flag_name="--request-file", error_code="INVALID_REQUEST")


def add_job_and_policy_subparsers(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_pol = subparsers.add_parser("policy", help="host-admin signed research policy management")
    pol_sub = p_pol.add_subparsers(dest="policy_action", required=True)

    p_preg = pol_sub.add_parser("register", help="register and HMAC-sign a research-policy/v1 file")
    p_preg.add_argument("--policy-file", required=True)
    p_preg.add_argument("--json", action="store_true")

    p_pins = pol_sub.add_parser("inspect", help="inspect and verify a signed research policy")
    p_pins.add_argument("--policy-id", required=True)
    p_pins.add_argument("--json", action="store_true")

    p_plst = pol_sub.add_parser("list", help="list signed research policies")
    p_plst.add_argument("--json", action="store_true")

    p_prev = pol_sub.add_parser("revoke", help="revoke a signed research policy")
    p_prev.add_argument("--policy-id", required=True)
    p_prev.add_argument("--reason", default="")
    p_prev.add_argument("--json", action="store_true")

    p_job = subparsers.add_parser("job", help="structured autonomous research job submission and control")
    job_sub = p_job.add_subparsers(dest="job_action", required=True)

    p_jsub = job_sub.add_parser("submit", help="validate and submit a research job under a signed host policy")
    p_jsub.add_argument("--request-file", default=None)
    p_jsub.add_argument("--request-b64", default=None)
    p_jsub.add_argument("--policy-id", default=None)
    p_jsub.add_argument("--task-id", default=None)
    p_jsub.add_argument("--idempotency-key", default=None)
    p_jsub.add_argument("--max-segments", type=int, default=None)
    p_jsub.add_argument("--run", action="store_true")
    p_jsub.add_argument("--wait", action="store_true")
    p_jsub.add_argument("--no-deliver", action="store_true")
    p_jsub.add_argument("--json", action="store_true")

    p_jrun = job_sub.add_parser("run", help="run an existing research job end-to-end")
    p_jrun.add_argument("--job-id", required=True)
    p_jrun.add_argument("--max-segments", type=int, default=None)
    p_jrun.add_argument("--wait", action="store_true")
    p_jrun.add_argument("--no-deliver", action="store_true")
    p_jrun.add_argument("--json", action="store_true")

    p_jstat = job_sub.add_parser("status", help="query job state, liveness, and Drive binding")
    p_jstat.add_argument("--job-id", required=True)
    p_jstat.add_argument("--verbose", action="store_true")
    p_jstat.add_argument("--json", action="store_true")

    p_jrec = job_sub.add_parser("recover", help="recover an interrupted job without privilege escalation")
    p_jrec.add_argument("--job-id", required=True)
    p_jrec.add_argument("--max-segments", type=int, default=None)
    p_jrec.add_argument("--resume", action="store_true")
    p_jrec.add_argument("--deliver", action="store_true")
    p_jrec.add_argument("--json", action="store_true")

    p_jcan = job_sub.add_parser("cancel", help="cancel a non-running research job")
    p_jcan.add_argument("--job-id", required=True)
    p_jcan.add_argument("--reason", default="")
    p_jcan.add_argument("--json", action="store_true")

    p_jres = job_sub.add_parser("result", help="read final research outcome and verified Drive delivery links")
    p_jres.add_argument("--job-id", required=True)
    p_jres.add_argument("--json", action="store_true")

    p_jlst = job_sub.add_parser("list", help="list research jobs")
    p_jlst.add_argument("--task-id", default=None)
    p_jlst.add_argument("--policy-id", default=None)
    p_jlst.add_argument("--state", default=None)
    p_jlst.add_argument("--limit", type=int, default=50)
    p_jlst.add_argument("--json", action="store_true")

    p_jdp = job_sub.add_parser(
        "dispatch-pending",
        help="host-trusted fixed worker advancing SUBMITTED jobs marked for decoupled host dispatch",
    )
    p_jdp.add_argument("--job-id", default=None)
    p_jdp.add_argument("--max-jobs", type=int, default=8)
    p_jdp.add_argument("--json", action="store_true")

    p_jid = job_sub.add_parser(
        "install-dispatcher",
        help="host-trusted installer for systemd user path/service units decoupling canonical-readonly jobs",
    )
    p_jid.add_argument("--unit-dir", type=Path, default=None)
    p_jid.add_argument("--rw-bin", type=Path, default=None)
    p_jid.add_argument("--no-enable", action="store_true", default=False)
    p_jid.add_argument("--json", action="store_true")


def dispatch_job_or_policy_cli(args: argparse.Namespace, config: JobStorageConfig) -> int:
    try:
        if args.subcommand == "policy":
            if args.policy_action == "register":
                raw_pol = _read_user_json_file(args.policy_file, flag_name="--policy-file", error_code="INVALID_POLICY")
                payload = register_policy(config, raw_pol)
            elif args.policy_action == "inspect":
                payload = inspect_policy(config, args.policy_id)
            elif args.policy_action == "list":
                payload = list_policies(config)
            elif args.policy_action == "revoke":
                payload = revoke_policy(config, args.policy_id, reason=args.reason)
            else:
                raise JobError("UNKNOWN_ACTION", f"unknown policy action: {args.policy_action}")
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
            return 0

        if args.subcommand == "job":
            if args.job_action == "submit":
                raw_req = _load_request_payload(args.request_file, args.request_b64)
                payload = submit_job(
                    config,
                    raw_req,
                    policy_id=args.policy_id,
                    task_id=args.task_id,
                    idempotency_key=args.idempotency_key,
                    max_segments=args.max_segments,
                )
                if args.run or args.wait:
                    jid = payload["job"]["job_id"]
                    caller = _get_caller_context(config)
                    if caller["mode"] == "canonical-readonly" and _is_host_dispatcher_active(config):
                        disp = request_host_dispatch(
                            config,
                            jid,
                            no_deliver=bool(args.no_deliver),
                            max_segments=args.max_segments,
                            wait=bool(args.wait),
                        )
                        payload["ran"] = bool(disp.get("wait_completed"))
                        payload["dispatched_to_host_worker"] = bool(disp.get("dispatched_to_host_worker"))
                        payload["execution_mode"] = disp.get("execution_mode")
                        payload["job"] = disp["job"]
                    else:
                        run_payload = run_job(
                            config,
                            jid,
                            no_deliver=bool(args.no_deliver),
                            max_segments_override=args.max_segments,
                        )
                        payload["ran"] = True
                        payload["job"] = run_payload["job"]
            elif args.job_action == "run":
                caller = _get_caller_context(config)
                if caller["mode"] == "canonical-readonly" and _is_host_dispatcher_active(config):
                    payload = request_host_dispatch(
                        config,
                        args.job_id,
                        no_deliver=bool(args.no_deliver),
                        max_segments=args.max_segments,
                        wait=bool(args.wait),
                    )
                else:
                    payload = run_job(
                        config,
                        args.job_id,
                        no_deliver=bool(args.no_deliver),
                        max_segments_override=args.max_segments,
                    )
            elif args.job_action == "dispatch-pending":
                payload = dispatch_pending_jobs(
                    config,
                    max_jobs=args.max_jobs,
                    job_id=args.job_id,
                )
            elif args.job_action == "install-dispatcher":
                payload = install_job_dispatcher(
                    config,
                    unit_dir=args.unit_dir,
                    rw_bin=args.rw_bin,
                    enable=not bool(args.no_enable),
                )
            elif args.job_action == "status":
                payload = status_job(config, args.job_id, verbose=bool(args.verbose))
            elif args.job_action == "recover":
                payload = recover_job(
                    config,
                    args.job_id,
                    resume=bool(args.resume),
                    deliver=bool(args.deliver),
                    max_segments_override=args.max_segments,
                )
            elif args.job_action == "cancel":
                payload = cancel_job(config, args.job_id, reason=args.reason)
            elif args.job_action == "result":
                payload = result_job(config, args.job_id)
            elif args.job_action == "list":
                payload = list_jobs(
                    config,
                    task_id=args.task_id,
                    policy_id=args.policy_id,
                    state=args.state,
                    limit=args.limit,
                )
            else:
                raise JobError("UNKNOWN_ACTION", f"unknown job action: {args.job_action}")
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
            return 0

        raise JobError("UNKNOWN_SUBCOMMAND", f"unknown subcommand: {args.subcommand}")
    except (JobError, rw.WorkspaceError) as exc:
        err_payload = {"ok": False, "code": exc.code, "reason": exc.reason}
        print(json.dumps(err_payload, ensure_ascii=False, sort_keys=True), file=sys.stderr)
        return exc.exit_code


__all__ = [
    "DISPATCHER_PATH_UNIT",
    "DISPATCHER_SERVICE_UNIT",
    "DISPATCHER_UNIT_MARKER",
    "JOB_CONTRACT",
    "JOB_SCHEMA_VERSION",
    "JOB_STATES",
    "POLICY_CONTRACT",
    "TERMINAL_DISPATCH_STATES",
    "TOOL_VERSION",
    "JobError",
    "JobStorageConfig",
    "add_job_and_policy_subparsers",
    "cancel_job",
    "default_jobs_staging_root",
    "default_jobs_state_root",
    "dispatch_job_or_policy_cli",
    "dispatch_pending_jobs",
    "inspect_policy",
    "install_job_dispatcher",
    "list_jobs",
    "list_policies",
    "recover_job",
    "register_policy",
    "request_host_dispatch",
    "result_job",
    "revoke_policy",
    "run_job",
    "status_job",
    "submit_job",
]
