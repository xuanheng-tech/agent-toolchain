"""Formal isolated Research Workspace CLI & state authority (`research-workspace/v1`).

Security & lifecycle invariants:
  - Fixed authoritative storage roots under ``Path.home()`` (never overrideable via
    public CLI flags or environment variables; isolated tests pass ``StorageConfig``).
  - Host-only ``0600`` HMAC authority key under ``0700`` state root signing immutable
    grant identity (``grant_mac``), full manifest integrity (``manifest_mac``),
    hash-chained audit logs (``prev_sha256`` + ``entry_sha256`` + ``entry_mac``), and
    outer-agent session bindings (``session_mac``).
  - Audited read-only input ingestion (``--readonly-file``, ``--readonly-git-export``,
    ``--readonly-dir``) materialized into sealed ``0500``/``0400`` copies with
    secret scanning, symlink/hardlink refusal, raw Git repo refusal, and pre-exec
    integrity verification.
  - Lock-before-read-and-claim concurrency discipline with monotonic ``record_version``,
    explicit ``active_execution`` / ``active_delivery`` claims, zero nested locks with
    Worktree Controller or ``rclone``, PGID kill on exit, and live-process-safe crash
    recovery checking ``(pid, boot_id, start_ticks)``.
  - Fail-closed ``/usr/bin/bwrap`` verification (root-owned, non-symlink, non-writable,
    live-probed; zero unsandboxed fallback) with whitelist ``--tmpfs /`` +
    ``--unshare-all`` + ``--unshare-net`` topology.
  - Drive delivery bridge bound to real Google Drive ``target_folder_id``, refusing
    unauthorized overwrites, performing post-upload remote size + MD5 readback, and
    strictly separating ``DRY_RUN``, ``PARTIAL_FAILED``, ``PARTIAL_INTERRUPTED``, and
    ``VERIFIED_DELIVERED`` (no ``--mark-delivered`` shortcut).
"""

from __future__ import annotations

import argparse
import base64
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
import fcntl
import grp
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any

from agent_toolchain import __version__, codex_runtime
from agent_toolchain.research_egress import (
    CODEX_MODEL_API_HOSTS,
    CODEX_REFRESH_HOST,
    EphemeralEgressProxy,
    EphemeralModelConnectProxy,
    domain_allowed,
)

TOOL_VERSION = __version__
SCHEMA_VERSION = 1
CONTRACT = "research-workspace/v1"
SESSION_CONTRACT = "research-workspace-session/v1"
MODE = "research-workspace"
ALLOWED_CLIENTS = frozenset({"agy", "codex", "claude", "grok"})
FORBIDDEN_CLIENTS = frozenset({"qoder-cn"})
FORBIDDEN_WORKSPACE_DIRS = frozenset({".agents", ".gemini", ".agent", "_agents", "_agent", ".git"})
SESSION_SETTINGS_PREFIX = "rws-settings-"
CANONICAL_SETTINGS_PREFIX = "crs-settings-"
RWS_CLAUDE_SETTINGS_PREFIX = "rws-claude-"
CRS_CLAUDE_SETTINGS_PREFIX = "crs-claude-"
RWS_CODEX_SETTINGS_PREFIX = "rws-codex-"
CODEX_SYSTEM_POLICY_DIR = Path("/etc/codex")
CRS_CODEX_SETTINGS_PREFIX = "crs-codex-"
RWS_GROK_SETTINGS_PREFIX = "rws-grok-"
CRS_GROK_SETTINGS_PREFIX = "crs-grok-"
ALL_GUARDED_SETTINGS_PREFIXES = (
    SESSION_SETTINGS_PREFIX,
    CANONICAL_SETTINGS_PREFIX,
    RWS_CLAUDE_SETTINGS_PREFIX,
    CRS_CLAUDE_SETTINGS_PREFIX,
    RWS_CODEX_SETTINGS_PREFIX,
    CRS_CODEX_SETTINGS_PREFIX,
    RWS_GROK_SETTINGS_PREFIX,
    CRS_GROK_SETTINGS_PREFIX,
)
NETWORK_PROFILES = ("offline", "public-data")
LIFECYCLE_STATES = ("REGISTERED", "ACTIVE", "RETAINED", "RESUMED", "DELIVERED", "ARCHIVED")
DEFAULT_MEMORY_BYTES = 2 * 1024**3
DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_READONLY_FILES = 10_000
MAX_READONLY_FILE_BYTES = 50 * 1024 * 1024
MAX_READONLY_TOTAL_BYTES = 200 * 1024 * 1024
HARD_MAX_READONLY_FILE_BYTES = 128 * 1024 * 1024
HARD_MAX_READONLY_TOTAL_BYTES = 512 * 1024 * 1024
HARD_MAX_DELIVERY_FILE_BYTES = 128 * 1024 * 1024
HARD_MAX_DELIVERY_TOTAL_BYTES = 512 * 1024 * 1024
HARD_MAX_EGRESS_RESPONSE_BYTES = 128 * 1024 * 1024
MAX_PEM_CERT_BYTES = 1 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024

# Belt-and-suspenders hard deny token (never the sole control; folder-ID binding enforces scope).
HARD_DENIED_DRIVE_TOKENS = ("1s3iKqVxDbxsiXeGGqJ4r6pu8g6kV5T2G",)

FORBIDDEN_HOST_MOUNT_SUFFIXES = (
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
    ".gemini",
    ".grok",
    ".qoder",
    ".qoder-cn",
    ".cursor",
    ".local/state/agent-toolchain",
    ".local/state/worktree-controller",
    ".env",
)

FORBIDDEN_SYSTEM_PREFIXES = (
    Path("/etc"),
    Path("/proc"),
    Path("/sys"),
    Path("/dev"),
    Path("/root"),
    Path("/boot"),
    Path("/var/lib"),
    Path("/var/run"),
    Path("/run"),
)

SENSITIVE_FILENAMES = frozenset(
    {
        ".env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        ".htpasswd",
        "rclone.conf",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "credentials.json",
    }
)

SENSITIVE_FILENAME_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx")

SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("private_key_header", re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("rclone_token", re.compile(rb'"access_token"\s*:\s*"[^"]{8,}"')),
    ("rclone_refresh_token", re.compile(rb'"refresh_token"\s*:\s*"[^"]{8,}"')),
    ("rclone_client_secret", re.compile(rb"client_secret\s*=\s*\S{8,}")),
    ("aws_access_key", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(rb"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    (
        "dotenv_secret",
        re.compile(
            rb"(?im)^\s*(?:export\s+)?['\"]?(?:API_KEY|SECRET_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|PASSWORD|TOKEN)['\"]?\s*[:=]\s*['\"]?\S{6,}"
        ),
    ),
    (
        "bearer_auth_token",
        re.compile(rb"(?i)Authorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    ),
    ("google_api_key", re.compile(rb"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "database_uri_with_password",
        re.compile(
            rb"\b(?:postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|clickhouse)://[^:\s/@]+:[^@\s]{4,}@"
        ),
    ),
    (
        "trading_or_account_secret",
        re.compile(
            rb"(?im)^\s*(?:export\s+)?['\"]?(?:BROKER_PASSWORD|ACCOUNT_PASSWORD|TRADING_TOKEN|TRADING_SECRET|"
            rb"FUND_ACCOUNT_PASSWORD|TRADE_ACCOUNT_SECRET|CLIENT_SECRET|OAUTH_TOKEN|"
            rb"ACCESS_TOKEN|REFRESH_TOKEN)['\"]?\s*[:=]\s*['\"]?\S{6,}"
        ),
    ),
    (
        "holdout_sealed_export_marker",
        re.compile(
            rb"(?im)(?:^#?\s*(?:HOLDOUT_SEALED_DATA|SEALED_HOLDOUT_EXPORT|"
            rb"DO_NOT_EXPORT_HOLDOUT|CONFIDENTIAL_ACCOUNT_CREDENTIALS)\b|"
            rb"\bholdout_(?:raw_export|sealed_dataset|ground_truth)\b)"
        ),
    ),
    (
        "protected_account_pii",
        re.compile(
            rb"(?im)^\s*(?:export\s+)?['\"]?(?:BANK_CARD_NUMBER|ID_CARD_NUMBER|BROKER_ACCOUNT_PIN)['\"]?\s*[:=]\s*['\"]?\S{6,}"
        ),
    ),
)

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_VALID_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,63}$")
_VALID_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,95}$")
_VALID_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_VALID_DOMAIN_RE = re.compile(
    r"^(?:\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_VALID_REMOTE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_VALID_FOLDER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,128}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_ZERO_SHA256 = "0" * 64


class WorkspaceError(Exception):
    """Fail-closed error carrying a machine-readable refusal code."""

    def __init__(self, code: str, reason: str, exit_code: int = 2) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.exit_code = exit_code


def default_state_root() -> Path:
    """Authoritative state root fixed under Path.home() (never XDG_STATE_HOME or env)."""
    return (
        Path.home() / ".local" / "state" / "agent-toolchain" / "research-workspaces" / "v1"
    ).resolve(strict=False)


def default_data_root() -> Path:
    """Authoritative data root fixed under Path.home() (never XDG_DATA_HOME or env)."""
    return (
        Path.home() / ".local" / "share" / "agent-toolchain" / "research-workspaces"
    ).resolve(strict=False)


@dataclass(frozen=True)
class StorageConfig:
    """Internal storage/runtime configuration (never exposed via public CLI flags or env)."""

    state_root: Path = field(default_factory=default_state_root)
    data_root: Path = field(default_factory=default_data_root)
    bwrap_bin: Path = Path("/usr/bin/bwrap")
    wc_bin: Path | None = None
    rclone_bin: Path | None = None
    wc_runner: Callable[[list[str], bool], tuple[int, dict[str, Any]]] | None = None
    rclone_runner: Callable[[list[str]], tuple[int, str, str]] | None = None
    allow_nonroot_bwrap_for_test: bool = False
    skip_governed_wc_check_for_test: bool = False
    governance_root: Path | None = None


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_grant_sha256(grant: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(grant)).hexdigest()


def _hmac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _grant_mac_payload(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "workspace_id": record.get("workspace_id"),
        "owner_uid": record.get("owner_uid"),
        "client_id": record.get("client_id"),
        "work_dir": record.get("work_dir"),
        "home_dir": record.get("home_dir"),
        "readonly_dir": record.get("readonly_dir"),
        "device": record.get("device"),
        "inode": record.get("inode"),
        "readonly_device": record.get("readonly_device"),
        "readonly_inode": record.get("readonly_inode"),
        "grant_sha256": record.get("grant_sha256"),
        "readonly_snapshot_sha256": record.get("readonly_snapshot_sha256"),
        "created_at": record.get("created_at"),
    }


def compute_grant_mac(key: bytes, record: dict[str, Any]) -> str:
    return _hmac_hex(key, canonical_json_bytes(_grant_mac_payload(record)))


def compute_manifest_mac(key: bytes, record: dict[str, Any]) -> str:
    unsigned = {k: v for k, v in record.items() if k != "manifest_mac"}
    return _hmac_hex(key, canonical_json_bytes(unsigned))


def compute_session_mac(key: bytes, session: dict[str, Any]) -> str:
    unsigned = {k: v for k, v in session.items() if k != "session_mac"}
    return _hmac_hex(key, canonical_json_bytes(unsigned))


# ---------------------------------------------------------------------------
# Host-only authority key & safe state-dir helpers
# ---------------------------------------------------------------------------


def _ensure_private_dir(path: Path, *, create: bool) -> None:
    if create:
        old_umask = os.umask(0o077)
        try:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        finally:
            os.umask(old_umask)
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise WorkspaceError("WORKSPACE_STATE_MISSING", f"state directory missing: {path}") from exc
    except OSError as exc:
        raise WorkspaceError("WORKSPACE_UNSAFE_STATE", f"cannot stat state directory: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise WorkspaceError("WORKSPACE_UNSAFE_STATE", f"state path is not a real directory: {path}")
    if st.st_uid != os.getuid():
        raise WorkspaceError("WORKSPACE_UNSAFE_STATE", f"state directory UID mismatch: {path}")
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise WorkspaceError(
            "WORKSPACE_UNSAFE_STATE",
            f"state directory must have mode 0700 (got {stat.S_IMODE(st.st_mode):04o}): {path}",
        )


def ensure_authority_key(state_root: Path) -> bytes:
    """Create or load the host-only 0600 32-byte HMAC authority key under ``state_root``."""
    _ensure_private_dir(state_root, create=True)
    key_path = state_root / ".authority.key"
    try:
        return read_authority_key(state_root)
    except WorkspaceError as exc:
        if exc.code != "AUTHORITY_KEY_MISSING":
            raise

    raw_key = secrets.token_bytes(32)
    tmp_path = state_root / f".authority.key.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_CLOEXEC | _O_NOFOLLOW
    try:
        fd = os.open(tmp_path, flags, 0o600)
    except OSError as exc:
        raise WorkspaceError("AUTHORITY_KEY_UNAVAILABLE", f"failed to create authority key: {exc}") from exc
    try:
        try:
            written = 0
            view = memoryview(raw_key)
            while written < len(raw_key):
                written += os.write(fd, view[written:])
            os.fchmod(fd, 0o600)
            os.fsync(fd)
            st = os.fstat(fd)
            if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size != 32:
                raise WorkspaceError("AUTHORITY_KEY_UNSAFE", "authority key permissions invalid after create")
        finally:
            os.close(fd)
        try:
            os.link(tmp_path, key_path)
        except FileExistsError:
            return read_authority_key(state_root)
        except OSError as exc:
            raise WorkspaceError("AUTHORITY_KEY_UNAVAILABLE", f"failed to install authority key: {exc}") from exc
        dir_fd = os.open(state_root, os.O_RDONLY | _O_CLOEXEC)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return raw_key
    finally:
        tmp_path.unlink(missing_ok=True)


def read_authority_key(state_root: Path) -> bytes:
    """Read and strictly validate the host-only 0600 32-byte HMAC authority key."""
    _ensure_private_dir(state_root, create=False)
    key_path = state_root / ".authority.key"
    flags = os.O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW
    try:
        fd = os.open(key_path, flags)
    except FileNotFoundError as exc:
        raise WorkspaceError("AUTHORITY_KEY_MISSING", f"authority key missing: {key_path}") from exc
    except OSError as exc:
        raise WorkspaceError("AUTHORITY_KEY_UNSAFE", f"cannot safely open authority key: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WorkspaceError("AUTHORITY_KEY_UNSAFE", "authority key is not a regular file")
        if st.st_uid != os.getuid():
            raise WorkspaceError("AUTHORITY_KEY_UNSAFE", "authority key UID mismatch")
        if stat.S_IMODE(st.st_mode) != 0o600:
            raise WorkspaceError(
                "AUTHORITY_KEY_UNSAFE",
                f"authority key must have mode 0600 (got {stat.S_IMODE(st.st_mode):04o})",
            )
        if st.st_size != 32:
            raise WorkspaceError("AUTHORITY_KEY_UNSAFE", "authority key must be exactly 32 bytes")
        data = os.read(fd, 64)
    finally:
        os.close(fd)
    if len(data) != 32:
        raise WorkspaceError("AUTHORITY_KEY_UNSAFE", "authority key read size mismatch")
    return data


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    _ensure_private_dir(path.parent, create=True)
    raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp_path = path.parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_CLOEXEC | _O_NOFOLLOW
    fd = os.open(tmp_path, flags, 0o600)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(raw):
            written += os.write(fd, view[written:])
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp_path, path)


def _read_json_safe(
    path: Path,
    *,
    missing_code: str = "WORKSPACE_NOT_FOUND",
    unsafe_code: str = "WORKSPACE_UNSAFE_STATE",
    corrupt_code: str = "WORKSPACE_CORRUPT_STATE",
    require_mode_0600: bool = True,
) -> dict[str, Any]:
    flags = os.O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise WorkspaceError(missing_code, f"state file missing: {path}") from exc
    except OSError as exc:
        raise WorkspaceError(unsafe_code, f"cannot safely read state file: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WorkspaceError(unsafe_code, f"state file is not a regular file: {path}")
        if st.st_uid != os.getuid():
            raise WorkspaceError(unsafe_code, f"state file UID mismatch: {path}")
        if require_mode_0600 and stat.S_IMODE(st.st_mode) != 0o600:
            raise WorkspaceError(
                unsafe_code,
                f"state file must have mode 0600 (got {stat.S_IMODE(st.st_mode):04o}): {path}",
            )
        if st.st_size > MAX_MANIFEST_BYTES:
            raise WorkspaceError(corrupt_code, f"state file exceeds size limit: {path}")
        chunks: list[bytes] = []
        remaining = MAX_MANIFEST_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise WorkspaceError(corrupt_code, f"state file exceeds size limit: {path}")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkspaceError(corrupt_code, f"invalid JSON in state file: {exc}") from exc
    if not isinstance(data, dict):
        raise WorkspaceError(corrupt_code, "state file must contain a JSON object")
    return data


@contextmanager
def _file_lock(lock_path: Path) -> Iterator[None]:
    _ensure_private_dir(lock_path.parent, create=True)
    old_umask = os.umask(0o077)
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_CLOEXEC, 0o600)
    finally:
        os.umask(old_umask)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise WorkspaceError("WORKSPACE_UNSAFE_STATE", f"unsafe lock file: {lock_path}")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _append_audit_chained(audit_path: Path, key: bytes, entry: dict[str, Any]) -> dict[str, Any]:
    """Append one hash-chained, HMAC-signed JSONL audit entry under a dedicated audit lock."""
    audit_lock = audit_path.with_name("audit.lock")
    with _file_lock(audit_lock):
        prev_sha = _ZERO_SHA256
        seq = 1
        if audit_path.exists() or audit_path.is_symlink():
            flags = os.O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW
            try:
                rfd = os.open(audit_path, flags)
            except OSError as exc:
                raise WorkspaceError("AUDIT_INTEGRITY_VIOLATION", f"unsafe audit log: {exc}") from exc
            try:
                st = os.fstat(rfd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                    raise WorkspaceError("AUDIT_INTEGRITY_VIOLATION", "audit log ownership/type invalid")
                content = b""
                while True:
                    chunk = os.read(rfd, 65536)
                    if not chunk:
                        break
                    content += chunk
            finally:
                os.close(rfd)
            lines = [ln for ln in content.decode("utf-8").splitlines() if ln.strip()]
            if lines:
                last = json.loads(lines[-1])
                if not isinstance(last, dict) or not isinstance(last.get("entry_sha256"), str):
                    raise WorkspaceError("AUDIT_INTEGRITY_VIOLATION", "corrupt tail entry in audit log")
                prev_sha = last["entry_sha256"]
                seq = int(last.get("seq", len(lines))) + 1

        body = {
            **entry,
            "seq": seq,
            "prev_sha256": prev_sha,
        }
        entry_sha = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
        entry_mac = _hmac_hex(key, f"{seq}:{prev_sha}:{entry_sha}".encode("ascii"))
        signed_entry = {
            **body,
            "entry_sha256": entry_sha,
            "entry_mac": entry_mac,
        }
        line = (
            json.dumps(signed_entry, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        wflags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_CLOEXEC | _O_NOFOLLOW
        old_umask = os.umask(0o077)
        try:
            wfd = os.open(audit_path, wflags, 0o600)
        finally:
            os.umask(old_umask)
        try:
            view = memoryview(line)
            written = 0
            while written < len(line):
                written += os.write(wfd, view[written:])
            os.fsync(wfd)
        finally:
            os.close(wfd)
        return signed_entry


def verify_audit_log(audit_path: Path, key: bytes) -> list[dict[str, Any]]:
    """Verify hash-chain and HMAC signatures across every entry in ``audit.jsonl``."""
    if not audit_path.exists() and not audit_path.is_symlink():
        return []
    flags = os.O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW
    try:
        fd = os.open(audit_path, flags)
    except OSError as exc:
        raise WorkspaceError("AUDIT_INTEGRITY_VIOLATION", f"cannot safely read audit log: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise WorkspaceError("AUDIT_INTEGRITY_VIOLATION", "audit log ownership/type invalid")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(fd)

    raw_text = b"".join(chunks).decode("utf-8")
    events: list[dict[str, Any]] = []
    expected_prev = _ZERO_SHA256
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise WorkspaceError("AUDIT_INTEGRITY_VIOLATION", f"corrupt JSON at audit line {idx}: {exc}") from exc
        if not isinstance(item, dict):
            raise WorkspaceError("AUDIT_INTEGRITY_VIOLATION", f"non-object audit entry at line {idx}")
        seq = item.get("seq")
        prev_sha = item.get("prev_sha256")
        entry_sha = item.get("entry_sha256")
        entry_mac = item.get("entry_mac")
        if seq != idx or prev_sha != expected_prev:
            raise WorkspaceError("AUDIT_INTEGRITY_VIOLATION", f"audit chain broken at line {idx}")
        unsigned = {k: v for k, v in item.items() if k not in {"entry_sha256", "entry_mac"}}
        actual_sha = hashlib.sha256(canonical_json_bytes(unsigned)).hexdigest()
        if not isinstance(entry_sha, str) or not hmac.compare_digest(entry_sha, actual_sha):
            raise WorkspaceError("AUDIT_INTEGRITY_VIOLATION", f"audit entry digest mismatch at line {idx}")
        expected_mac = _hmac_hex(key, f"{seq}:{prev_sha}:{entry_sha}".encode("ascii"))
        if not isinstance(entry_mac, str) or not hmac.compare_digest(entry_mac, expected_mac):
            raise WorkspaceError("AUDIT_INTEGRITY_VIOLATION", f"audit entry HMAC mismatch at line {idx}")
        expected_prev = entry_sha
        events.append(item)
    return events


# ---------------------------------------------------------------------------
# Kernel process identity & /proc lineage helpers
# ---------------------------------------------------------------------------


def read_boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def read_proc_stat(pid: int) -> tuple[str, int, int] | None:
    """Return ``(state_char, ppid, start_ticks)`` for ``pid`` or None if absent."""
    if type(pid) is not int or pid < 1:
        return None
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="surrogateescape")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    rest = raw[rparen + 2 :].split()
    if len(rest) < 20:
        return None
    try:
        state_char = rest[0]
        ppid = int(rest[1])
        start_ticks = int(rest[19])
    except ValueError:
        return None
    return state_char, ppid, start_ticks


def process_identity_for_pid(pid: int) -> dict[str, Any] | None:
    info = read_proc_stat(pid)
    if info is None:
        return None
    state_char, _ppid, start_ticks = info
    if state_char == "Z":
        return None
    return {
        "pid": pid,
        "boot_id": read_boot_id(),
        "start_ticks": start_ticks,
    }


def current_process_identity() -> dict[str, Any]:
    ident = process_identity_for_pid(os.getpid())
    if ident is None:
        raise WorkspaceError("PROCESS_IDENTITY_UNAVAILABLE", "unable to read /proc/self/stat")
    return ident


def is_process_identity_alive(ident: dict[str, Any] | None) -> bool:
    """Return True iff the exact kernel process ``(pid, boot_id, start_ticks)`` is still alive."""
    if not isinstance(ident, dict):
        return False
    pid = ident.get("pid")
    boot_id = ident.get("boot_id")
    start_ticks = ident.get("start_ticks")
    if type(pid) is not int or pid < 1 or not isinstance(boot_id, str) or type(start_ticks) is not int:
        return False
    try:
        if boot_id != read_boot_id():
            return False
    except OSError:
        return True  # Fail closed if /proc boot_id is unreadable.
    info = read_proc_stat(pid)
    if info is None:
        return False
    state_char, _ppid, observed_ticks = info
    if state_char == "Z":
        return False
    return observed_ticks == start_ticks


def _read_proc_cmdline(pid: int) -> tuple[str, ...]:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return ()
    if not raw:
        return ()
    parts = [chunk.decode("utf-8", errors="surrogateescape") for chunk in raw.split(b"\x00")]
    while parts and parts[-1] == "":
        parts.pop()
    return tuple(parts)


def collect_ancestor_lineage(
    start_pid: int | None = None,
    *,
    max_depth: int = 64,
) -> list[dict[str, Any]]:
    """Collect ``(pid, boot_id, start_ticks, state, exe_realpath, cmdline)`` from ``start_pid`` upward."""
    cur_pid = os.getpid() if start_pid is None else start_pid
    boot_id = read_boot_id()
    seen: set[int] = set()
    lineage: list[dict[str, Any]] = []
    for _ in range(max_depth):
        if cur_pid < 1 or cur_pid in seen:
            break
        seen.add(cur_pid)
        info = read_proc_stat(cur_pid)
        if info is None:
            break
        state_char, ppid, start_ticks = info
        try:
            exe_real = os.path.realpath(f"/proc/{cur_pid}/exe")
        except OSError:
            exe_real = ""
        lineage.append(
            {
                "pid": cur_pid,
                "boot_id": boot_id,
                "start_ticks": start_ticks,
                "state": state_char,
                "exe_realpath": exe_real,
                "cmdline": _read_proc_cmdline(cur_pid),
            }
        )
        if ppid <= 0 or ppid == cur_pid:
            break
        cur_pid = ppid
    return lineage


# ---------------------------------------------------------------------------
# Authoritative outer-session bindings (<state_root>/sessions/<sid>.json)
# ---------------------------------------------------------------------------


def _sessions_dir(state_root: Path) -> Path:
    return state_root / "sessions"


def session_settings_path_for_id(
    state_root: Path,
    session_id: str,
    *,
    prefix: str = SESSION_SETTINGS_PREFIX,
) -> Path:
    if not _VALID_SESSION_ID_RE.fullmatch(session_id):
        raise WorkspaceError("INVALID_SESSION_ID", f"invalid session_id: {session_id!r}")
    if prefix not in ALL_GUARDED_SETTINGS_PREFIXES:
        raise WorkspaceError("INVALID_SESSION_ID", f"unsupported settings prefix: {prefix!r}")
    return _sessions_dir(state_root) / f"{prefix}{session_id}.json"


def _extract_settings_arg_from_cmdline(cmdline: Sequence[str]) -> str | None:
    for idx, tok in enumerate(cmdline):
        if tok == "--settings" and idx + 1 < len(cmdline):
            return cmdline[idx + 1]
        if tok.startswith("--settings="):
            return tok.split("=", 1)[1]
    return None


def _detect_research_session_indicator(
    lineage: list[dict[str, Any]],
    state_root: Path,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Detect whether any ancestor carries a kernel-cmdline guarded session ``--settings`` marker.

    Covers both Research Workspace (``rws-settings-*``) and governed Canonical Read-only
    (``crs-settings-*``) sessions. Raises ``SESSION_AUTH_AMBIGUOUS`` if multiple ancestors match.
    """
    sessions_dir_norm = os.path.normpath(str(_sessions_dir(state_root)))
    matches: list[tuple[dict[str, Any], str | None, str]] = []
    for anc in lineage:
        cmdline = anc.get("cmdline") or ()
        settings_arg = _extract_settings_arg_from_cmdline(cmdline)
        if not settings_arg:
            continue
        norm_arg = os.path.normpath(settings_arg)
        base_name = os.path.basename(norm_arg)
        in_sessions_dir = norm_arg.startswith(sessions_dir_norm + os.sep)
        matched_prefix = next(
            (pref for pref in ALL_GUARDED_SETTINGS_PREFIXES if base_name.startswith(pref)),
            None,
        )
        has_guarded_settings_name = matched_prefix is not None and base_name.endswith(".json")
        has_legacy_rws_dir = "rws-agy-settings-" in norm_arg
        if in_sessions_dir or has_guarded_settings_name or has_legacy_rws_dir:
            indicated_sid: str | None = None
            if has_guarded_settings_name and matched_prefix is not None:
                cand_sid = base_name.removeprefix(matched_prefix).removesuffix(".json")
                if _VALID_SESSION_ID_RE.fullmatch(cand_sid):
                    indicated_sid = cand_sid
                    if not (_sessions_dir(state_root) / f"{cand_sid}.json").exists():
                        prefixed_sid = f"{matched_prefix}{cand_sid}"
                        if (
                            _VALID_SESSION_ID_RE.fullmatch(prefixed_sid)
                            and (_sessions_dir(state_root) / f"{prefixed_sid}.json").exists()
                        ):
                            indicated_sid = prefixed_sid
            matches.append((anc, indicated_sid, norm_arg))
    if not matches:
        return None, None, None
    if len(matches) > 1:
        raise WorkspaceError("SESSION_AUTH_AMBIGUOUS", "multiple guarded-session cmdline indicators in ancestor lineage")
    return matches[0]


def verify_workspace_no_customization_dirs(work_dir: Path, readonly_dir: Path) -> None:
    """Fail closed if any forbidden customization or Git directory exists in workspace roots."""
    for label, root in (("work_dir", work_dir), ("readonly_dir", readonly_dir)):
        if not root.exists():
            continue
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        try:
            root_dev = os.fstat(root_fd).st_dev

            def _scan(dir_fd: int, prefix: str, *, _label: str = label, _root_dev: int = root_dev) -> None:
                for name in sorted(os.listdir(dir_fd)):
                    rel = f"{prefix}/{name}" if prefix else name
                    if name in FORBIDDEN_WORKSPACE_DIRS:
                        raise WorkspaceError(
                            "WORKSPACE_CUSTOMIZATION_DIR_FORBIDDEN",
                            f"forbidden customization/repo entry {rel!r} present in {_label}",
                        )
                    st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                    if stat.S_ISLNK(st.st_mode) or st.st_dev != _root_dev:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        sub_fd = os.open(
                            name, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=dir_fd
                        )
                        try:
                            _scan(sub_fd, rel)
                        finally:
                            os.close(sub_fd)

            _scan(root_fd, "")
        finally:
            os.close(root_fd)


def write_session_record(config: StorageConfig, session: dict[str, Any]) -> Path:
    """Sign with host authority key and atomically persist an active session record."""
    sid = session.get("session_id")
    if not isinstance(sid, str) or not _VALID_SESSION_ID_RE.fullmatch(sid):
        raise WorkspaceError("INVALID_SESSION_ID", f"invalid session_id: {sid!r}")
    key = ensure_authority_key(config.state_root)
    sdir = _sessions_dir(config.state_root)
    _ensure_private_dir(sdir, create=True)
    record = {
        **session,
        "schema_version": SCHEMA_VERSION,
        "contract": SESSION_CONTRACT,
        "owner_uid": os.getuid(),
    }
    record["session_mac"] = compute_session_mac(key, record)
    dest = sdir / f"{sid}.json"
    _atomic_write_json(dest, record)
    return dest


def remove_session_record(config: StorageConfig, session_id: str) -> None:
    if not _VALID_SESSION_ID_RE.fullmatch(session_id):
        return
    sdir = _sessions_dir(config.state_root)
    targets = [sdir / f"{session_id}.json"]
    for pref in ALL_GUARDED_SETTINGS_PREFIXES:
        targets.append(sdir / f"{pref}{session_id}.json")
        if session_id.startswith(pref):
            stripped = session_id.removeprefix(pref)
            if stripped:
                targets.append(sdir / f"{pref}{stripped}.json")
    for target in targets:
        with suppress(OSError):
            if target.exists() and not target.is_symlink():
                os.chmod(target, 0o600)
            target.unlink(missing_ok=True)


def _verify_session_dict(
    data: dict[str, Any],
    key: bytes,
    lineage_by_pid: dict[int, dict[str, Any]],
) -> tuple[bool, bool]:
    """Return ``(matches_live_ancestor, is_dead_stale)``; raises on any tamper."""
    if (
        data.get("contract") != SESSION_CONTRACT
        or data.get("schema_version") != SCHEMA_VERSION
        or data.get("owner_uid") != os.getuid()
    ):
        raise WorkspaceError("SESSION_AUTH_INVALID", "session record contract or UID invalid")
    stored_mac = data.get("session_mac")
    expected_mac = compute_session_mac(key, data)
    if not isinstance(stored_mac, str) or not hmac.compare_digest(stored_mac, expected_mac):
        raise WorkspaceError("SESSION_AUTH_INVALID", "session record HMAC verification failed")

    pid = data.get("pid")
    boot_id = data.get("boot_id")
    start_ticks = data.get("start_ticks")
    exe_real = data.get("exe_realpath")
    if (
        type(pid) is not int
        or not isinstance(boot_id, str)
        or type(start_ticks) is not int
        or not isinstance(exe_real, str)
        or not exe_real
    ):
        raise WorkspaceError("SESSION_AUTH_INVALID", "session record process binding malformed")

    anc = lineage_by_pid.get(pid)
    if (
        anc is not None
        and anc["boot_id"] == boot_id
        and anc["start_ticks"] == start_ticks
        and anc["state"] != "Z"
    ):
        if anc["exe_realpath"] != exe_real:
            raise WorkspaceError(
                "SESSION_AUTH_INVALID",
                f"ancestor PID {pid} executable mismatch ({anc['exe_realpath']!r} != {exe_real!r})",
            )
        recorded_settings = data.get("settings_path")
        if recorded_settings is not None:
            observed_settings = _extract_settings_arg_from_cmdline(anc.get("cmdline") or ())
            if not observed_settings or os.path.normpath(observed_settings) != os.path.normpath(
                str(recorded_settings)
            ):
                raise WorkspaceError(
                    "SESSION_AUTH_INVALID",
                    f"ancestor PID {pid} settings_path binding mismatch",
                )
        if data.get("client_id") == "claude" and data.get("strict_mcp_isolated") is True:
            cmdline_toks = tuple(anc.get("cmdline") or ())
            if "--strict-mcp-config" not in cmdline_toks:
                raise WorkspaceError(
                    "SESSION_AUTH_INVALID",
                    f"ancestor PID {pid} claude session missing required --strict-mcp-config",
                )
        return True, False

    if not is_process_identity_alive({"pid": pid, "boot_id": boot_id, "start_ticks": start_ticks}):
        return False, True
    return False, False


def find_matching_ancestor_session(
    config: StorageConfig,
    *,
    start_pid: int | None = None,
    expected_session_id: str | None = None,
    prune_dead: bool = True,
) -> dict[str, Any] | None:
    """Locate an HMAC-verified active Research Workspace session matching our /proc lineage.

    Strictly separates genuine non-research sessions (returns ``None``) from authentication-failed
    Research Workspace sessions (raises ``SESSION_AUTH_INVALID`` and NEVER downgrades to ``None``).
    """
    lineage = collect_ancestor_lineage(start_pid=start_pid)
    lineage_by_pid = {item["pid"]: item for item in lineage}
    indicator_anc, indicated_sid, indicated_settings = _detect_research_session_indicator(
        lineage, config.state_root
    )

    sdir = _sessions_dir(config.state_root)
    if not sdir.exists() and not sdir.is_symlink():
        if expected_session_id is not None:
            raise WorkspaceError("SESSION_AUTH_INVALID", "no active session registry found")
        if indicator_anc is not None:
            raise WorkspaceError(
                "SESSION_AUTH_INVALID",
                f"research session indicator detected on ancestor PID {indicator_anc['pid']} "
                "but session registry is missing; refusing downgrade to normal session",
            )
        return None

    _ensure_private_dir(config.state_root, create=False)
    _ensure_private_dir(sdir, create=False)
    key = read_authority_key(config.state_root)

    target_sid = expected_session_id or indicated_sid
    if target_sid is not None:
        if expected_session_id is not None and indicated_sid is not None and expected_session_id != indicated_sid:
            raise WorkspaceError(
                "SESSION_AUTH_INVALID",
                f"expected session_id {expected_session_id!r} disagrees with ancestor cmdline indicator {indicated_sid!r}",
            )
        if not _VALID_SESSION_ID_RE.fullmatch(target_sid):
            raise WorkspaceError("SESSION_AUTH_INVALID", f"invalid session_id: {target_sid!r}")
        spath = sdir / f"{target_sid}.json"
        data = _read_json_safe(
            spath,
            missing_code="SESSION_AUTH_INVALID",
            unsafe_code="SESSION_AUTH_INVALID",
            corrupt_code="SESSION_AUTH_INVALID",
        )
        if data.get("session_id") != target_sid:
            raise WorkspaceError("SESSION_AUTH_INVALID", "session_id mismatch in session record")
        matched, _stale = _verify_session_dict(data, key, lineage_by_pid)
        if not matched:
            raise WorkspaceError(
                "SESSION_AUTH_INVALID",
                f"caller process lineage does not match registered session {target_sid!r}",
            )
        if indicator_anc is not None and data.get("pid") != indicator_anc["pid"]:
            raise WorkspaceError(
                "SESSION_AUTH_INVALID",
                "registered session PID does not match research-session cmdline ancestor",
            )
        if (
            indicated_settings is not None
            and data.get("settings_path")
            and os.path.normpath(str(data["settings_path"])) != indicated_settings
        ):
            raise WorkspaceError("SESSION_AUTH_INVALID", "session settings_path binding mismatch")
        return data

    matches: list[dict[str, Any]] = []
    for entry in sorted(sdir.iterdir()):
        if entry.name.startswith(".") and ".tmp." in entry.name:
            continue
        if not entry.name.endswith(".json"):
            continue
        data = _read_json_safe(
            entry,
            missing_code="SESSION_AUTH_INVALID",
            unsafe_code="SESSION_AUTH_INVALID",
            corrupt_code="SESSION_AUTH_INVALID",
            require_mode_0600=False,
        )
        # Skip 0400 settings files (rws-claude-<sid>.json, crs-claude-<sid>.json, rws-settings-<sid>.json)
        # which do not carry the signed `research-workspace-session/v1` contract.
        if data.get("contract") != SESSION_CONTRACT:
            continue
        # Signed session records MUST have mode 0600!
        if stat.S_IMODE(entry.lstat().st_mode) != 0o600:
            raise WorkspaceError(
                "SESSION_AUTH_INVALID",
                f"session record file must have mode 0600: {entry}",
            )
        matched, is_stale = _verify_session_dict(data, key, lineage_by_pid)
        if matched:
            matches.append(data)
        elif is_stale and prune_dead:
            with suppress(OSError):
                entry.unlink(missing_ok=True)

    if not matches:
        if indicator_anc is not None:
            raise WorkspaceError(
                "SESSION_AUTH_INVALID",
                f"research session indicator detected on ancestor PID {indicator_anc['pid']} "
                "with no verified matching session record; refusing downgrade to normal session",
            )
        return None
    if len(matches) > 1:
        raise WorkspaceError("SESSION_AUTH_AMBIGUOUS", "multiple active ancestor research sessions found")
    return matches[0]


def _require_no_conflicting_active_session(
    record: dict[str, Any],
    *,
    allowed_session_id: str | None = None,
) -> None:
    active_sess = record.get("active_session")
    if active_sess is None:
        return
    if not isinstance(active_sess, dict):
        raise WorkspaceError("WORKSPACE_CORRUPT_STATE", "active_session field in manifest is malformed")
    active_sid = str(active_sess.get("session_id") or "")
    client_alive = is_process_identity_alive(active_sess.get("client_process"))
    launcher_alive = is_process_identity_alive(active_sess.get("launcher_process"))
    if allowed_session_id is not None and active_sid == allowed_session_id:
        if active_sess.get("phase") == "RUNNING" and not client_alive:
            raise WorkspaceError(
                "WORKSPACE_RECOVERY_REQUIRED",
                f"active research session {active_sid!r} client process is no longer alive; run `recover`",
            )
        return
    if client_alive or launcher_alive:
        raise WorkspaceError(
            "WORKSPACE_SESSION_ACTIVE",
            f"workspace {record['workspace_id']!r} already has an active research session ({active_sid})",
        )
    raise WorkspaceError(
        "WORKSPACE_RECOVERY_REQUIRED",
        f"workspace {record['workspace_id']!r} has an unsettled dead research session ({active_sid}); "
        "run `research-workspace recover` first",
    )


def claim_workspace_session(
    config: StorageConfig,
    workspace_id: str,
    *,
    session_id: str,
    client_id: str,
    launcher_process: dict[str, Any],
    settings_path: str,
    hook_fingerprint: str,
    hook_exe_realpath: str | None = None,
) -> dict[str, Any]:
    """Atomically claim the single active outer research session slot on ``workspace_id``."""
    if not _VALID_SESSION_ID_RE.fullmatch(session_id):
        raise WorkspaceError("INVALID_SESSION_ID", f"invalid session_id: {session_id!r}")
    _ws_dir, _mpath, _apath, lock_path = _workspace_paths(config.state_root, workspace_id)
    now = _now_iso()
    with _file_lock(lock_path):
        record, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=True
        )
        if record["state"] == "ARCHIVED":
            raise WorkspaceError("WORKSPACE_ARCHIVED", f"workspace {workspace_id!r} is ARCHIVED")
        if record.get("active_execution") is not None or record.get("active_delivery") is not None:
            raise WorkspaceError(
                "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED",
                f"workspace {workspace_id!r} has an active execution or delivery; wait or run `recover`",
            )
        _require_no_conflicting_active_session(record)
        work_dir = Path(record["work_dir"]).resolve(strict=True)
        readonly_dir = Path(record["readonly_dir"]).resolve(strict=True)
        verify_workspace_no_customization_dirs(work_dir, readonly_dir)

        record["active_session"] = {
            "session_id": session_id,
            "client_id": client_id,
            "phase": "STARTING",
            "launcher_process": launcher_process,
            "client_process": None,
            "exe_realpath": None,
            "settings_path": settings_path,
            "hook_fingerprint": hook_fingerprint,
            "hook_exe_realpath": hook_exe_realpath,
            "started_at": now,
        }
        record["state"] = "ACTIVE"
        record["updated_at"] = now
        _sign_and_write_manifest(manifest_path, record, key)
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": "session_claim",
                "workspace_id": workspace_id,
                "session_id": session_id,
                "client_id": client_id,
                "hook_fingerprint": hook_fingerprint,
                "state": "ACTIVE",
            },
        )
    return record


def bind_workspace_session_client(
    config: StorageConfig,
    workspace_id: str,
    *,
    session_id: str,
    client_process: dict[str, Any],
    exe_realpath: str,
    strict_mcp_isolated: bool | None = None,
) -> Path:
    """Bind the live client process into ``manifest.active_session`` and write signed session record."""
    _ws_dir, _mpath, _apath, lock_path = _workspace_paths(config.state_root, workspace_id)
    now = _now_iso()
    with _file_lock(lock_path):
        record, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=False
        )
        active_sess = record.get("active_session")
        if not isinstance(active_sess, dict) or active_sess.get("session_id") != session_id:
            raise WorkspaceError("WORKSPACE_CONFLICT", f"active_session claim lost for {session_id!r}")
        active_sess["phase"] = "RUNNING"
        active_sess["client_process"] = client_process
        active_sess["exe_realpath"] = exe_realpath
        record["updated_at"] = now
        _sign_and_write_manifest(manifest_path, record, key)
        sess_payload: dict[str, Any] = {
            "session_id": session_id,
            "workspace_id": workspace_id,
            "client_id": active_sess["client_id"],
            "pid": client_process["pid"],
            "boot_id": client_process["boot_id"],
            "start_ticks": client_process["start_ticks"],
            "exe_realpath": exe_realpath,
            "work_dir": str(Path(record["work_dir"]).resolve(strict=True)),
            "readonly_dir": str(Path(record["readonly_dir"]).resolve(strict=True)),
            "grant_sha256": record["grant_sha256"],
            "settings_path": active_sess.get("settings_path"),
            "hook_fingerprint": active_sess.get("hook_fingerprint"),
            "hook_exe_realpath": active_sess.get("hook_exe_realpath"),
            "require_active_session": True,
        }
        if strict_mcp_isolated is not None:
            sess_payload["strict_mcp_isolated"] = strict_mcp_isolated
        session_file = write_session_record(config, sess_payload)
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": "session_bind",
                "workspace_id": workspace_id,
                "session_id": session_id,
                "client_pid": client_process["pid"],
            },
        )
    return session_file


def release_workspace_session(
    config: StorageConfig,
    workspace_id: str,
    *,
    session_id: str,
    exit_code: int | None = None,
) -> None:
    """Release the active outer research session claim AFTER the client process has terminated."""
    remove_session_record(config, session_id)
    _ws_dir, _mpath, _apath, lock_path = _workspace_paths(config.state_root, workspace_id)
    now = _now_iso()
    with _file_lock(lock_path):
        try:
            record, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
                config, workspace_id, verify_readonly_snapshot=False
            )
        except WorkspaceError:
            return
        active_sess = record.get("active_session")
        if not isinstance(active_sess, dict) or active_sess.get("session_id") != session_id:
            return
        rec_settings = active_sess.get("settings_path")
        if isinstance(rec_settings, str) and rec_settings:
            from agent_toolchain.client_adapters import cleanup_session_settings_file

            cleanup_session_settings_file(rec_settings)
        record["active_session"] = None
        if (
            record["state"] != "ARCHIVED"
            and record.get("active_execution") is None
            and record.get("active_delivery") is None
        ):
            record["state"] = "RETAINED"
        record["updated_at"] = now
        _sign_and_write_manifest(manifest_path, record, key)
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": "session_end",
                "workspace_id": workspace_id,
                "session_id": session_id,
                "exit_code": exit_code,
                "state": record["state"],
            },
        )


def resolve_codex_client() -> Path:
    found = shutil.which("codex")
    if not found or not (client := Path(found).resolve()).is_relative_to("/usr"):
        raise WorkspaceError("CLIENT_BIN_UNAVAILABLE", "install Codex under /usr")
    return client


def codex_host_auth_file(allowed_domains: Sequence[str]) -> Path:
    if any((CODEX_SYSTEM_POLICY_DIR / f).exists() for f in ("requirements.toml", "managed_config.toml", "config.toml", "hooks.json")):
        raise WorkspaceError(
            "CODEX_SYSTEM_POLICY_PRESENT",
            "the host Codex policy must be integrated into the research profile",
        )
    if domain_allowed(CODEX_REFRESH_HOST, tuple(allowed_domains)):
        raise WorkspaceError(
            "CODEX_REFRESH_DOMAIN_GRANTED",
            "the public-data grant includes the host-only Codex refresh endpoint",
        )
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    auth_file = home.expanduser().absolute() / "auth.json"
    if not auth_file.is_file():
        raise WorkspaceError("CODEX_HOST_LOGIN_MISSING", "Codex needs a file-backed ChatGPT login on the host")
    return auth_file


@dataclass(frozen=True)
class CodexModelTransport:
    socket_path: Path
    auth_file: Path
    refresh_denied: threading.Event = field(default_factory=threading.Event)

    def wait(self, proc: subprocess.Popen[bytes], timeout: float | None) -> int:
        # Interactive Codex can stay open after an authentication failure.
        deadline = time.monotonic() + timeout if timeout is not None else None
        while proc.poll() is None:
            interval = 0.25 if deadline is None else min(0.25, deadline - time.monotonic())
            if interval <= 0:
                raise subprocess.TimeoutExpired(proc.args, timeout)
            if self.refresh_denied.wait(interval):
                _kill_process_group_quiet(proc.pid)
                return proc.wait(timeout=5)
        return proc.returncode


@contextmanager
def codex_model_transport(allowed_domains: Sequence[str]) -> Iterator[CodexModelTransport]:
    auth_file = codex_host_auth_file(allowed_domains)

    with tempfile.TemporaryDirectory(prefix="rws-codex-") as temp:
        transport = CodexModelTransport(Path(temp) / "model.sock", auth_file)

        def observe(entry: dict[str, Any]) -> None:
            if entry.get("code") == "MODEL_PROXY_HOST_FORBIDDEN":
                host = entry["target"].partition(":")[0].lower().rstrip(".")
                if host == CODEX_REFRESH_HOST:
                    transport.refresh_denied.set()

        with EphemeralModelConnectProxy(
            socket_path=transport.socket_path, allowed_hosts=CODEX_MODEL_API_HOSTS, audit_callback=observe
        ):
            yield transport
    if transport.refresh_denied.is_set():
        raise WorkspaceError(
            "CODEX_HOST_REFRESH_REQUIRED",
            "Codex attempted to refresh its login. Refresh the login on the host and start a new session.",
        )


def launch_confined_codex(
    storage: StorageConfig,
    wid: str,
    sid: str | None,
    version: str | None,
    args: list[str],
    *,
    model: str = codex_runtime.MODEL,
    effort: str = codex_runtime.EFFORT,
    timeout_seconds: float | None = None,
) -> int:
    record, *_ = load_and_verify_workspace(storage, wid, verify_readonly_snapshot=False)
    if record["client_id"] != "codex":
        raise WorkspaceError("WORKSPACE_GRANT_MISMATCH", "workspace was not granted to Codex")
    if version is None:
        from agent_toolchain import client_adapters

        profile = record["grant"]["network_profile"]
        version = client_adapters.accepted_codex_version(storage.governance_root, profile)
        if version is None:
            raise WorkspaceError("CODEX_RESEARCH_GUARD_UNAVAILABLE", f"Codex research profile {profile!r} awaits host acceptance")
    verify_workspace_no_customization_dirs(
        Path(record["work_dir"]), Path(record["readonly_dir"])
    )
    cmd = [
        "/usr/bin/python3",
        "-I",
        "/work/runtime/codex_runtime.py",
        str(resolve_codex_client()),
        version,
        model,
        effort,
        *args,
    ]
    with codex_model_transport(record["grant"]["allowed_domains"]) as transport:
        rc, _ = execute_in_workspace(
            storage,
            wid,
            cmd,
            session_id=sid or f"codex-{secrets.token_hex(6)}",
            run_id=f"codex-{secrets.token_hex(8)}",
            timeout_seconds=timeout_seconds,
            codex_transport=transport,
        )
    return rc


def launch_workspace_client_session(
    config: StorageConfig,
    workspace_id: str,
    *,
    client_id: str = "claude",
    session_id: str | None = None,
    client_args: Sequence[str] = (),
    client_bin: Path | None = None,
    guard_hook_bin: Path | None = None,
    continuation_brief_path: Path | None = None,
    delegated_runner: Callable[[list[str], Path, dict[str, str], Path], int] | None = None,
) -> int:
    """Launch an interactive or `--print` client session (`claude`, `codex`, `grok`, or `agy`) in RWS.

    Enforces:
      - `0400` session-scoped `--settings` file (`rws-claude-<sid>.json` etc.) under `<state_root>/sessions/`
      - `--strict-mcp-config` for Claude Code `2.1.332` (zero touch to `~/.claude/settings.json` or `~/.claude.json`)
      - Synchronized 2-pipe `PR_SET_PDEATHSIG(SIGKILL)` + PGID trampoline binding `/proc` `(pid, boot_id, start_ticks, exe_realpath)`
        and `settings_path` into the HMAC-signed session record BEFORE the client execs
      - Guaranteed `0400` settings file and session record cleanup on exit after PGID death.
    """
    from agent_toolchain import drive_fetch
    from agent_toolchain.client_adapters import (
        ClientAdapterError,
        build_client_launch_plan,
        cleanup_session_settings_file,
    )

    if client_id == "codex":
        args = list(client_args)
        if args[:1] == ["--"]:
            args = args[1:]
        options = argparse.ArgumentParser(prog="Codex research", allow_abbrev=False, exit_on_error=False)
        options.add_argument("--model", default=codex_runtime.MODEL)
        options.add_argument("--effort", default=codex_runtime.EFFORT, choices=["low", "medium", "high", "xhigh", "max"])
        options.add_argument("prompt", nargs="?")
        try:
            opts, extra = options.parse_known_args(args)
        except argparse.ArgumentError as exc:
            raise WorkspaceError("CLIENT_ARG_FORBIDDEN", str(exc)) from exc
        if extra:
            raise WorkspaceError("CLIENT_ARG_FORBIDDEN", "supply only model, effort and one optional prompt")
        return launch_confined_codex(
            config, workspace_id, session_id, None, [opts.prompt] if opts.prompt else [],
            model=opts.model, effort=opts.effort,
        )

    if client_id in FORBIDDEN_CLIENTS or client_id not in ALLOWED_CLIENTS:
        raise WorkspaceError(
            "CLIENT_FORBIDDEN",
            f"client {client_id!r} is strictly forbidden from Research Workspace launch",
        )

    record, _key, _mp, _ap, _lp = load_and_verify_workspace(
        config, workspace_id, verify_readonly_snapshot=True
    )
    if record["state"] == "ARCHIVED":
        raise WorkspaceError("WORKSPACE_ARCHIVED", f"workspace {workspace_id!r} is ARCHIVED")
    verify_bwrap(config)

    work_dir = Path(record["work_dir"]).resolve(strict=True)
    readonly_dir = Path(record["readonly_dir"]).resolve(strict=True)
    verify_workspace_no_customization_dirs(work_dir, readonly_dir)
    network_profile = str((record.get("grant") or {}).get("network_profile") or "offline")

    sid = session_id or f"sess-{client_id}-{secrets.token_hex(8)}"
    try:
        plan = build_client_launch_plan(
            client_id=client_id,
            session_mode="research-workspace",
            session_id=sid,
            state_root=config.state_root,
            working_dir=work_dir,
            guard_hook_bin=guard_hook_bin,
            client_bin=client_bin,
            network_profile=network_profile,
            additional_read_dirs=(readonly_dir, drive_fetch.prepare_inbox(sid)),
            client_args=client_args,
            continuation_brief_path=continuation_brief_path,
            allow_missing_client_bin=delegated_runner is not None and client_bin is None,
        )
    except ClientAdapterError as exc:
        raise WorkspaceError(exc.code, exc.reason, exit_code=exc.exit_code) from exc

    claimed = False
    proc: subprocess.Popen[bytes] | None = None
    exit_code: int | None = None
    try:
        claim_workspace_session(
            config,
            workspace_id,
            session_id=sid,
            client_id=client_id,
            launcher_process=current_process_identity(),
            settings_path=str(plan.settings_path),
            hook_fingerprint=plan.hook_fingerprint,
            hook_exe_realpath=plan.hook_exe_realpath,
        )
        claimed = True

        child_env = dict(os.environ)
        for drop_key in plan.env_unset:
            child_env.pop(drop_key, None)
        child_env.update(plan.env_overrides)

        if delegated_runner is not None:
            self_ident = current_process_identity()
            self_exe = os.path.realpath(f"/proc/{self_ident['pid']}/exe")
            bind_workspace_session_client(
                config,
                workspace_id,
                session_id=sid,
                client_process=self_ident,
                exe_realpath=self_exe,
                strict_mcp_isolated=False,
            )
            # Clear settings_path and hook_fingerprint in the in-process delegated_runner
            # session record so in-process hook calls match the test runner's own /proc cmdline
            # while keeping the 0400 settings_path file on disk for verification and cleanup on exit.
            sess_rec_path = _sessions_dir(config.state_root) / f"{sid}.json"
            if sess_rec_path.exists():
                s_rec = _read_json_safe(sess_rec_path)
                s_rec.pop("settings_path", None)
                s_rec.pop("hook_fingerprint", None)
                write_session_record(config, s_rec)
            exit_code = delegated_runner(list(plan.argv), work_dir, child_env, plan.settings_path)
            return exit_code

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
                    json.dumps(list(plan.argv)),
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
                raise WorkspaceError("SESSION_BIND_FAILED", "child trampoline failed before PR_SET_PDEATHSIG ready")
            proc_ident = process_identity_for_pid(proc.pid)
            if proc_ident is None:
                raise WorkspaceError("SESSION_BIND_FAILED", "failed reading child /proc identity")
            bind_workspace_session_client(
                config,
                workspace_id,
                session_id=sid,
                client_process=proc_ident,
                exe_realpath=plan.client_exe_realpath,
                strict_mcp_isolated=plan.strict_mcp_isolated,
            )
            os.write(go_w, b"G")
        except Exception:
            with suppress(OSError):
                os.write(go_w, b"X")
            if proc.poll() is None:
                with suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            raise
        finally:
            with suppress(OSError):
                os.close(ready_r)
            with suppress(OSError):
                os.close(go_w)

        exit_code = proc.wait()
        return exit_code
    finally:
        if proc is not None and proc.poll() is None:
            with suppress(OSError):
                os.killpg(proc.pid, signal.SIGTERM)
            try:
                exit_code = proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                with suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
                exit_code = proc.wait()
        if claimed:
            release_workspace_session(
                config,
                workspace_id,
                session_id=sid,
                exit_code=exit_code,
            )
        cleanup_session_settings_file(plan.settings_path)


# ---------------------------------------------------------------------------
# Path safety, governance, and secret-scanning helpers
# ---------------------------------------------------------------------------


def _is_unbounded_home_scope(path: Path) -> bool:
    home = Path.home()
    try:
        resolved_home = home.resolve(strict=True)
    except OSError:
        return True
    return path in (home, resolved_home) or path in home.parents or path in resolved_home.parents


def _has_git_checkout_marker(path: Path) -> bool:
    """Return True if ``path`` or an ancestor is a real Git checkout or WC-governed tree."""
    for parent in (path, *path.parents):
        if (parent / ".agents" / "worktree-policy.toml").exists():
            return True
        git_entry = parent / ".git"
        if git_entry.is_symlink():
            return True
        if git_entry.is_file():
            try:
                head = git_entry.read_bytes()[:64]
            except OSError:
                return True
            if head.startswith(b"gitdir: "):
                return True
        elif git_entry.is_dir() and ((git_entry / "HEAD").is_file() or (git_entry / "worktree-controller").is_dir()):
            return True
    return False


def _wc_bin(config: StorageConfig) -> str:
    if config.wc_bin is not None:
        if not config.wc_bin.is_file():
            raise WorkspaceError("WC_UNAVAILABLE", f"worktree-controller not found: {config.wc_bin}")
        return str(config.wc_bin)
    fixed = Path.home() / ".local" / "bin" / "worktree-controller"
    if fixed.is_file() and os.access(fixed, os.X_OK):
        return str(fixed)
    found = shutil.which("worktree-controller")
    if not found or not Path(found).is_file():
        raise WorkspaceError("WC_UNAVAILABLE", "worktree-controller executable not found")
    return found


def _run_wc_host_execution(
    args: list[str],
    config: StorageConfig,
    *,
    allow_error: bool = False,
) -> tuple[int, dict[str, Any]]:
    if config.wc_runner is not None:
        return config.wc_runner(args, allow_error)
    cmd = [_wc_bin(config), "host-execution", *args, "--json"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    payload: dict[str, Any] = {}
    if proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            payload = {"raw_stdout": proc.stdout.strip()}
    if proc.returncode != 0 and not allow_error:
        raise WorkspaceError(
            "HOST_EXECUTION_FAILED",
            f"worktree-controller host-execution failed (rc={proc.returncode}): "
            f"{proc.stderr.strip() or proc.stdout.strip()}",
        )
    return proc.returncode, payload


def _touches_governed_git_checkout(path: Path, config: StorageConfig) -> bool:
    if _has_git_checkout_marker(path):
        return True
    if config.skip_governed_wc_check_for_test:
        return False
    proc = subprocess.run(
        [_wc_bin(config), "writer-session", "describe", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return True
    try:
        decision = json.loads(proc.stdout).get("decision", {})
    except json.JSONDecodeError:
        return True
    return decision.get("code") != "OUTSIDE_CONTROLLER_GOVERNANCE"


def _is_sensitive_filename(name: str) -> bool:
    low = name.lower()
    if low in SENSITIVE_FILENAMES or low.startswith(".env."):
        return True
    if low.startswith(("service-account", "client_secret")) and low.endswith(".json"):
        return True
    return any(low.endswith(suf) for suf in SENSITIVE_FILENAME_SUFFIXES)


def _is_forbidden_sensitive_host_path(path: Path, state_root: Path | None = None) -> bool:
    resolved = path.resolve(strict=False)
    home = Path.home().resolve(strict=False)
    if resolved == Path("/") or resolved == home:
        return True
    for prefix in FORBIDDEN_SYSTEM_PREFIXES:
        if resolved == prefix or resolved.is_relative_to(prefix):
            return True
    if state_root is not None:
        sr = state_root.resolve(strict=False)
        if resolved == sr or resolved.is_relative_to(sr):
            return True
    for suffix in FORBIDDEN_HOST_MOUNT_SUFFIXES:
        forbidden = (home / suffix).resolve(strict=False)
        if resolved == forbidden or resolved.is_relative_to(forbidden):
            return True
    return _is_sensitive_filename(resolved.name)


def _scan_bytes_for_secrets(raw: bytes, label: str) -> None:
    for rule_name, pattern in SENSITIVE_PATTERNS:
        if pattern.search(raw):
            raise WorkspaceError(
                "SENSITIVE_CONTENT_BLOCKED",
                f"refused: {label} matched sensitive pattern {rule_name!r}",
            )


_PEM_BLOCK_RE = re.compile(
    r"(?m)^-----BEGIN ([A-Z0-9 ]+)-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END ([A-Z0-9 ]+)-----\r?$"
)


def _extract_public_x509_pem_blocks(raw: bytes, *, allow_comments: bool = True) -> list[str] | None:
    """Return list of normalized public X.509 CERTIFICATE PEM blocks iff ``raw`` contains ONLY valid certs."""
    if not raw or len(raw) > MAX_PEM_CERT_BYTES:
        return None
    for _rule_name, pattern in SENSITIVE_PATTERNS:
        if pattern.search(raw):
            return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    blocks: list[str] = []
    pos = 0
    for match in _PEM_BLOCK_RE.finditer(text):
        between = text[pos : match.start()]
        for line in between.splitlines():
            stripped = line.strip()
            if stripped and not (allow_comments and stripped.startswith("#")):
                return None
        start_label = match.group(1).strip()
        end_label = match.group(3).strip()
        if start_label != "CERTIFICATE" or end_label != "CERTIFICATE":
            return None
        block = match.group(0).replace("\r\n", "\n").strip()
        try:
            der = ssl.PEM_cert_to_DER_cert(block)
        except ValueError:
            return None
        if not der:
            return None
        blocks.append(block)
        pos = match.end()
    if not blocks:
        return None
    trailing = text[pos:]
    for line in trailing.splitlines():
        stripped = line.strip()
        if stripped and not (allow_comments and stripped.startswith("#")):
            return None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cadata="\n".join(blocks) + "\n")
    except (ssl.SSLError, ValueError):
        return None
    return blocks


def is_valid_public_x509_pem_bytes(raw: bytes) -> bool:
    """Return True iff ``raw`` contains ONLY valid public X.509 CERTIFICATE PEM block(s) and zero secrets."""
    return _extract_public_x509_pem_blocks(raw, allow_comments=True) is not None


def _verify_all_ca_blocks_chain_to_os(blocks: list[str], label: str) -> None:
    """Verify EVERY certificate block asserts CA:TRUE and chains cleanly to the OS trust store via stdin."""
    # 1. Verify EVERY certificate individually asserts CA:TRUE (no multi-cert PEM smuggling!).
    for idx, block in enumerate(blocks, start=1):
        bc = subprocess.run(
            ["openssl", "x509", "-noout", "-ext", "basicConstraints"],
            input=block + "\n",
            capture_output=True,
            text=True,
            check=False,
        )
        if bc.returncode != 0 or "CA:TRUE" not in bc.stdout:
            raise WorkspaceError(
                "INVALID_TLS_CA",
                f"trusted TLS CA certificate #{idx} must assert CA:TRUE basicConstraints: {label}",
            )

    # 2. Iteratively verify every certificate chains to OS trust store (supporting ordered/unordered multi-intermediate chains).
    verified_blocks: list[str] = []
    remaining = list(enumerate(blocks, start=1))
    last_err = ""
    while remaining:
        progressed = False
        next_remaining: list[tuple[int, str]] = []
        untrusted_path: Path | None = None
        try:
            if verified_blocks:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    prefix="at-ca-chain-",
                    suffix=".pem",
                    delete=False,
                ) as tf:
                    os.chmod(tf.name, 0o600)
                    tf.write("\n".join(verified_blocks) + "\n")
                    untrusted_path = Path(tf.name)
            for idx, block in remaining:
                cmd = ["openssl", "verify"]
                if untrusted_path is not None:
                    cmd.extend(["-untrusted", str(untrusted_path)])
                ver = subprocess.run(
                    cmd,
                    input=block + "\n",
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if ver.returncode == 0 and ": OK" in ver.stdout:
                    verified_blocks.append(block)
                    progressed = True
                else:
                    last_err = f"cert #{idx}: {(ver.stderr or ver.stdout).strip()[:160]}"
                    next_remaining.append((idx, block))
        finally:
            if untrusted_path is not None:
                untrusted_path.unlink(missing_ok=True)
        if not progressed:
            raise WorkspaceError(
                "INVALID_TLS_CA",
                f"trusted TLS CA certificate failed system trust-store verification ({last_err}): {label}",
            )
        remaining = next_remaining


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


def validate_trusted_tls_ca_file(path: Path, *, include_pem: bool = False) -> dict[str, Any]:
    """Verify a host-controlled public intermediate X.509 CA PEM chaining cleanly to OS trust store."""
    if not path.is_absolute() or ".." in path.parts:
        raise WorkspaceError("INVALID_TLS_CA", f"trusted TLS CA path must be clean absolute: {path}")
    _assert_no_symlink_components(path)
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC)
    except OSError as exc:
        raise WorkspaceError("INVALID_TLS_CA", f"trusted TLS CA file unavailable: {path}") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1:
            raise WorkspaceError("INVALID_TLS_CA", f"trusted TLS CA must be a non-hardlinked regular file: {path}")
        if not is_safe_owner_and_mode(fst, allow_root=True):
            raise WorkspaceError("INVALID_TLS_CA", f"trusted TLS CA owner or permissions unsafe: {path}")
        if fst.st_size <= 0 or fst.st_size > MAX_PEM_CERT_BYTES:
            raise WorkspaceError("INVALID_TLS_CA", f"trusted TLS CA file size invalid: {path}")
        buf = bytearray()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > MAX_PEM_CERT_BYTES:
                raise WorkspaceError("INVALID_TLS_CA", f"trusted TLS CA grew beyond limit: {path}")
    finally:
        os.close(fd)

    raw = bytes(buf)
    blocks = _extract_public_x509_pem_blocks(raw, allow_comments=False)
    if blocks is None:
        raise WorkspaceError(
            "SENSITIVE_CONTENT_BLOCKED",
            f"trusted TLS CA file failed strict public X.509 certificate verification: {path}",
        )
    _verify_all_ca_blocks_chain_to_os(blocks, str(path))
    info: dict[str, Any] = {
        "path": str(path),
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "cert_count": len(blocks),
    }
    if include_pem:
        info["pem_data"] = "\n".join(blocks) + "\n"
    return info


def _stream_copy_hash_and_scan(
    src_fd: int,
    dest_path: Path,
    *,
    max_file_bytes: int,
    label: str,
    is_pem: bool = False,
    scan_content: bool = True,
    seal_mode: int = 0o400,
) -> tuple[int, str, str, str | None]:
    """Stream-copy ``src_fd`` to sealed ``dest_path`` with bounded RAM, overlap secret scan, and X.509 PEM validation."""
    if is_pem:
        pem_limit = min(max_file_bytes, MAX_PEM_CERT_BYTES)
        buf = bytearray()
        while True:
            chunk = os.read(src_fd, 65536)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > pem_limit:
                raise WorkspaceError(
                    "SENSITIVE_CONTENT_BLOCKED",
                    f"PEM file exceeds public certificate size limit ({pem_limit}): {label}",
                )
        raw = bytes(buf)
        if not is_valid_public_x509_pem_bytes(raw):
            raise WorkspaceError(
                "SENSITIVE_CONTENT_BLOCKED",
                f"PEM file is not a strictly public X.509 certificate (private keys/secrets refused): {label}",
            )
        dest_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_CLOEXEC | _O_NOFOLLOW
        old_umask = os.umask(0o077)
        try:
            out_fd = os.open(dest_path, flags, seal_mode)
        finally:
            os.umask(old_umask)
        try:
            view = memoryview(raw)
            pos = 0
            while pos < len(raw):
                pos += os.write(out_fd, view[pos:])
            os.fsync(out_fd)
            os.fchmod(out_fd, seal_mode)
        except Exception:
            os.close(out_fd)
            dest_path.unlink(missing_ok=True)
            raise
        os.close(out_fd)
        return (
            len(raw),
            hashlib.sha256(raw).hexdigest(),
            hashlib.md5(raw, usedforsecurity=False).hexdigest(),
            "public_x509_certificate",
        )

    dest_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_CLOEXEC | _O_NOFOLLOW
    old_umask = os.umask(0o077)
    try:
        out_fd = os.open(dest_path, flags, 0o600)
    finally:
        os.umask(old_umask)
    sha = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    total = 0
    overlap = b""
    overlap_at_line_start = True
    try:
        while True:
            chunk = os.read(src_fd, 262144)
            if not chunk:
                break
            total += len(chunk)
            if total > max_file_bytes:
                raise WorkspaceError(
                    "READONLY_INPUT_TOO_LARGE",
                    f"file exceeds max_file_bytes ({max_file_bytes}): {label}",
                )
            if scan_content:
                window = overlap + chunk
                scan_buf = window if overlap_at_line_start else (b" " + window)
                _scan_bytes_for_secrets(scan_buf, label)
                if len(window) > 4096:
                    overlap_at_line_start = window[-4097:-4096] == b"\n"
                    overlap = window[-4096:]
                else:
                    overlap = window
            sha.update(chunk)
            md5.update(chunk)
            view = memoryview(chunk)
            pos = 0
            while pos < len(chunk):
                pos += os.write(out_fd, view[pos:])
        os.fsync(out_fd)
        os.fchmod(out_fd, seal_mode)
    except Exception:
        os.close(out_fd)
        dest_path.unlink(missing_ok=True)
        raise
    os.close(out_fd)
    return total, sha.hexdigest(), md5.hexdigest(), None


def _normalize_domains(raw_domains: list[str], network_profile: str) -> list[str]:
    if network_profile == "offline":
        if raw_domains:
            raise WorkspaceError("INVALID_NETWORK_GRANT", "--allow-domain is invalid when network_profile=offline")
        return []
    domains: set[str] = set()
    for raw in raw_domains:
        dom = raw.strip().rstrip(".").lower()
        if "*" in dom:
            raise WorkspaceError("INVALID_NETWORK_GRANT", f"wildcard '*' domain is forbidden: {raw!r}")
        if not _VALID_DOMAIN_RE.fullmatch(dom):
            raise WorkspaceError("INVALID_NETWORK_GRANT", f"invalid allowed domain: {raw!r}")
        if (
            dom in {"localhost", "localhost.localdomain"}
            or dom.endswith(".local")
            or dom.endswith(".internal")
            or dom.endswith(".localhost")
        ):
            raise WorkspaceError("INVALID_NETWORK_GRANT", f"internal domain cannot be allowlisted: {raw!r}")
        domains.add(dom)
    if not domains:
        raise WorkspaceError(
            "INVALID_NETWORK_GRANT",
            "network_profile=public-data requires at least one explicit --allow-domain",
        )
    return sorted(domains)


# ---------------------------------------------------------------------------
# Audited Read-Only Input Ingestion & Snapshot Integrity
# ---------------------------------------------------------------------------


def _parse_alias_spec(spec: str, flag_name: str) -> tuple[str, str]:
    if "=" not in spec:
        raise WorkspaceError("INVALID_READONLY_INPUT", f"{flag_name} requires '<alias>=<source>': {spec!r}")
    alias, raw_src = spec.split("=", 1)
    alias = alias.strip()
    raw_src = raw_src.strip()
    if not _VALID_ALIAS_RE.fullmatch(alias) or alias in {".", ".."}:
        raise WorkspaceError("INVALID_READONLY_INPUT", f"invalid readonly alias: {alias!r}")
    if not raw_src or any(ch in raw_src for ch in ("\x00", "\r", "\n")):
        raise WorkspaceError("INVALID_READONLY_INPUT", f"invalid readonly source: {spec!r}")
    return alias, raw_src


def _write_sealed_file(dest: Path, raw: bytes) -> None:
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_CLOEXEC | _O_NOFOLLOW
    old_umask = os.umask(0o077)
    try:
        fd = os.open(dest, flags, 0o400)
    finally:
        os.umask(old_umask)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(raw):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.fchmod(fd, 0o400)
    finally:
        os.close(fd)


def _seal_readonly_tree(root: Path) -> None:
    """Seal every file to 0400 and every directory (bottom-up) to 0500."""
    for dirpath, _dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        dp = Path(dirpath)
        for fn in filenames:
            os.chmod(dp / fn, 0o400)
        os.chmod(dp, 0o500)


def _unseal_and_remove_tree(root: Path) -> None:
    if not root.exists() and not root.is_symlink():
        return
    if root.is_symlink():
        root.unlink(missing_ok=True)
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dp = Path(dirpath)
        with suppress(OSError):
            os.chmod(dp, 0o700)
        for dn in dirnames:
            with suppress(OSError):
                os.chmod(dp / dn, 0o700)
        for fn in filenames:
            with suppress(OSError):
                os.chmod(dp / fn, 0o600)
    shutil.rmtree(root, ignore_errors=True)


def compute_tree_snapshot_sha256(root: Path) -> tuple[str, int, int]:
    """Walk ``root`` strictly with O_NOFOLLOW; return ``(tree_sha256, file_count, total_bytes)``."""
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    records: list[dict[str, Any]] = []
    total_bytes = [0]
    try:
        root_st = os.fstat(root_fd)
        if root_st.st_uid != os.getuid():
            raise WorkspaceError("READONLY_INPUT_TAMPERED", "readonly directory UID mismatch")

        def _walk(dir_fd: int, prefix: str) -> None:
            for name in sorted(os.listdir(dir_fd)):
                rel = f"{prefix}/{name}" if prefix else name
                st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    raise WorkspaceError("READONLY_INPUT_TAMPERED", f"unexpected symlink in readonly dir: {rel}")
                if st.st_dev != root_st.st_dev or st.st_uid != root_st.st_uid:
                    raise WorkspaceError("READONLY_INPUT_TAMPERED", f"device/UID mismatch in readonly dir: {rel}")
                if stat.S_ISDIR(st.st_mode):
                    sub_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=dir_fd)
                    try:
                        sub_st = os.fstat(sub_fd)
                        if (sub_st.st_dev, sub_st.st_ino) != (st.st_dev, st.st_ino):
                            raise WorkspaceError("READONLY_INPUT_TAMPERED", f"dir inode changed: {rel}")
                        _walk(sub_fd, rel)
                    finally:
                        os.close(sub_fd)
                elif stat.S_ISREG(st.st_mode):
                    if st.st_nlink > 1:
                        raise WorkspaceError("READONLY_INPUT_TAMPERED", f"hardlinked file in readonly dir: {rel}")
                    ffd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=dir_fd)
                    try:
                        fst = os.fstat(ffd)
                        if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                            raise WorkspaceError("READONLY_INPUT_TAMPERED", f"file changed during verify: {rel}")
                        h = hashlib.sha256()
                        size = 0
                        while True:
                            chunk = os.read(ffd, 65536)
                            if not chunk:
                                break
                            h.update(chunk)
                            size += len(chunk)
                    finally:
                        os.close(ffd)
                    total_bytes[0] += size
                    records.append({"path": rel, "bytes": size, "sha256": h.hexdigest()})
                else:
                    raise WorkspaceError("READONLY_INPUT_TAMPERED", f"unsupported file type in readonly dir: {rel}")

        _walk(root_fd, "")
    finally:
        os.close(root_fd)

    digest = hashlib.sha256(canonical_json_bytes(records)).hexdigest()
    return digest, len(records), total_bytes[0]


def _ingest_readonly_file(
    alias: str,
    raw_path: str,
    readonly_root: Path,
    state_root: Path,
    running_counts: list[int],
    *,
    max_file_bytes: int = MAX_READONLY_FILE_BYTES,
    max_total_bytes: int = MAX_READONLY_TOTAL_BYTES,
) -> dict[str, Any]:
    host_path = Path(os.path.expanduser(raw_path))
    if not host_path.is_absolute():
        raise WorkspaceError("INVALID_READONLY_INPUT", f"--readonly-file must be absolute: {raw_path!r}")
    is_pem = host_path.name.lower().endswith(".pem")
    if not is_pem and _is_forbidden_sensitive_host_path(host_path, state_root):
        raise WorkspaceError("SENSITIVE_MOUNT_REFUSED", f"refusing sensitive host file: {host_path}")
    # Open without following the final symlink component and verify parent path safety.
    try:
        lst = host_path.lstat()
    except OSError as exc:
        raise WorkspaceError("INVALID_READONLY_INPUT", f"readonly file unavailable: {raw_path!r}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise WorkspaceError("READONLY_SYMLINK_REFUSED", f"symlink refused for --readonly-file: {raw_path!r}")
    if not stat.S_ISREG(lst.st_mode):
        raise WorkspaceError("INVALID_READONLY_INPUT", f"--readonly-file must be a regular file: {raw_path!r}")
    if lst.st_nlink > 1:
        raise WorkspaceError("READONLY_HARDLINK_REFUSED", f"hardlinked file refused (st_nlink={lst.st_nlink}): {raw_path!r}")
    if lst.st_size > max_file_bytes:
        raise WorkspaceError("READONLY_INPUT_TOO_LARGE", f"readonly file exceeds limit: {raw_path!r}")

    resolved = host_path.resolve(strict=True)
    if is_pem:
        # Still refuse .pem inside forbidden sensitive roots (~/.ssh, ~/.config/rclone, etc.).
        if _is_forbidden_sensitive_host_path(resolved.parent, state_root):
            raise WorkspaceError("SENSITIVE_MOUNT_REFUSED", f"refusing sensitive host file: {resolved}")
    elif _is_forbidden_sensitive_host_path(resolved, state_root):
        raise WorkspaceError("SENSITIVE_MOUNT_REFUSED", f"refusing sensitive host file: {resolved}")

    dest = readonly_root / alias
    fd = os.open(host_path, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
            raise WorkspaceError("READONLY_TOCTOU_REFUSED", f"file identity changed while ingesting: {raw_path!r}")
        file_bytes, file_sha, _file_md5, cert_class = _stream_copy_hash_and_scan(
            fd,
            dest,
            max_file_bytes=max_file_bytes,
            label=f"readonly-file:{alias}",
            is_pem=is_pem,
            seal_mode=0o400,
        )
    finally:
        os.close(fd)

    running_counts[0] += 1
    running_counts[1] += file_bytes
    if running_counts[0] > MAX_READONLY_FILES or running_counts[1] > max_total_bytes:
        dest.unlink(missing_ok=True)
        raise WorkspaceError("READONLY_INPUT_TOO_LARGE", "readonly inputs exceeded total file/byte limit")

    out: dict[str, Any] = {
        "kind": "file",
        "alias": alias,
        "source_path": str(resolved),
        "sandbox_path": f"/work/readonly/{alias}",
        "bytes": file_bytes,
        "sha256": file_sha,
    }
    if cert_class is not None:
        out["classification"] = cert_class
    return out


def _ingest_readonly_git_export(
    alias: str,
    raw_spec: str,
    readonly_root: Path,
    state_root: Path,
    running_counts: list[int],
    *,
    max_file_bytes: int = MAX_READONLY_FILE_BYTES,
    max_total_bytes: int = MAX_READONLY_TOTAL_BYTES,
) -> dict[str, Any]:
    if "@" not in raw_spec:
        raise WorkspaceError(
            "INVALID_READONLY_INPUT",
            f"--readonly-git-export requires '<alias>=<repo>@<commit_or_ref>[:<subpath>]': {raw_spec!r}",
        )
    repo_raw, ref_and_sub = raw_spec.rsplit("@", 1)
    if ":" in ref_and_sub:
        ref_raw, subpath_raw = ref_and_sub.split(":", 1)
    else:
        ref_raw, subpath_raw = ref_and_sub, ""
    ref = ref_raw.strip()
    subpath = subpath_raw.strip().strip("/")
    if not ref or any(ch in ref for ch in ("\x00", "\r", "\n", " ")):
        raise WorkspaceError("INVALID_READONLY_INPUT", f"invalid git ref: {ref_raw!r}")
    if subpath:
        sub_parts = subpath.split("/")
        if any(p in {"", ".", "..", ".git"} for p in sub_parts):
            raise WorkspaceError("INVALID_READONLY_INPUT", f"invalid git export subpath: {subpath!r}")

    repo_path = Path(os.path.expanduser(repo_raw))
    if not repo_path.is_absolute():
        raise WorkspaceError("INVALID_READONLY_INPUT", f"git export repo must be absolute: {repo_raw!r}")
    try:
        repo_resolved = repo_path.resolve(strict=True)
    except OSError as exc:
        raise WorkspaceError("INVALID_READONLY_INPUT", f"git export repo not found: {repo_raw!r}") from exc
    if not repo_resolved.is_dir() or _is_forbidden_sensitive_host_path(repo_resolved, state_root):
        raise WorkspaceError("SENSITIVE_MOUNT_REFUSED", f"refusing git export from: {repo_resolved}")

    git_env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0")
    rev = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-C", str(repo_resolved), "rev-parse", "--verify", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
        env=git_env,
        check=False,
    )
    if rev.returncode != 0:
        raise WorkspaceError("GIT_EXPORT_FAILED", f"cannot resolve git commit {ref!r} in {repo_resolved}: {rev.stderr.strip()}")
    commit_oid = rev.stdout.strip()
    if not _HEX40_RE.fullmatch(commit_oid):
        raise WorkspaceError("GIT_EXPORT_FAILED", f"invalid resolved commit OID: {commit_oid!r}")

    archive_cmd = [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-C",
        str(repo_resolved),
        "archive",
        "--format=tar",
        commit_oid,
    ]
    if subpath:
        archive_cmd.extend(["--", subpath])
    arch = subprocess.run(archive_cmd, capture_output=True, env=git_env, check=False)
    if arch.returncode != 0:
        raise WorkspaceError(
            "GIT_EXPORT_FAILED",
            f"git archive failed for {repo_resolved}@{commit_oid}: {arch.stderr.decode('utf-8', errors='replace').strip()}",
        )

    dest_dir = readonly_root / alias
    dest_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    exported_files = 0
    exported_bytes = 0
    with tarfile.open(fileobj=io.BytesIO(arch.stdout), mode="r:") as tf:
        for member in tf.getmembers():
            name = member.name.lstrip("./")
            if not name:
                continue
            parts = [p for p in name.split("/") if p]
            if not parts or any(p in {".", "..", ".git"} for p in parts) or member.name.startswith("/"):
                raise WorkspaceError("READONLY_UNSAFE_ENTRY", f"unsafe archive member path: {member.name!r}")
            if member.issym() or member.islnk():
                raise WorkspaceError("READONLY_SYMLINK_REFUSED", f"link refused in git export: {name}")
            if member.isdir():
                (dest_dir / Path(*parts)).mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            if not member.isreg():
                raise WorkspaceError("READONLY_UNSAFE_ENTRY", f"non-regular archive member refused: {name}")
            if any(_is_sensitive_filename(part) for part in parts):
                raise WorkspaceError("SENSITIVE_CONTENT_BLOCKED", f"sensitive filename refused in git export: {name}")
            if member.size > max_file_bytes:
                raise WorkspaceError("READONLY_INPUT_TOO_LARGE", f"git export file exceeds limit: {name}")
            extracted = tf.extractfile(member)
            if extracted is None:
                raise WorkspaceError("GIT_EXPORT_FAILED", f"failed reading archive member: {name}")
            raw = extracted.read(max_file_bytes + 1)
            if len(raw) > max_file_bytes:
                raise WorkspaceError("READONLY_INPUT_TOO_LARGE", f"git export file exceeds limit: {name}")
            running_counts[0] += 1
            running_counts[1] += len(raw)
            if running_counts[0] > MAX_READONLY_FILES or running_counts[1] > max_total_bytes:
                raise WorkspaceError("READONLY_INPUT_TOO_LARGE", "readonly inputs exceeded total file/byte limit")
            _scan_bytes_for_secrets(raw, f"readonly-git-export:{alias}/{name}")
            _write_sealed_file(dest_dir / Path(*parts), raw)
            exported_files += 1
            exported_bytes += len(raw)

    if exported_files == 0:
        raise WorkspaceError("GIT_EXPORT_EMPTY", f"git export yielded no regular files: {raw_spec!r}")
    tree_sha, verified_count, verified_bytes = compute_tree_snapshot_sha256(dest_dir)
    return {
        "kind": "git-export",
        "alias": alias,
        "repo": str(repo_resolved),
        "requested_ref": ref,
        "commit_oid": commit_oid,
        "subpath": subpath,
        "sandbox_path": f"/work/readonly/{alias}",
        "file_count": verified_count,
        "total_bytes": verified_bytes,
        "tree_sha256": tree_sha,
    }


def _ingest_readonly_dir(
    alias: str,
    raw_dir: str,
    readonly_root: Path,
    state_root: Path,
    running_counts: list[int],
    *,
    max_file_bytes: int = MAX_READONLY_FILE_BYTES,
    max_total_bytes: int = MAX_READONLY_TOTAL_BYTES,
) -> dict[str, Any]:
    host_dir = Path(os.path.expanduser(raw_dir))
    if not host_dir.is_absolute():
        raise WorkspaceError("INVALID_READONLY_INPUT", f"--readonly-dir must be absolute: {raw_dir!r}")
    try:
        lst = host_dir.lstat()
    except OSError as exc:
        raise WorkspaceError("INVALID_READONLY_INPUT", f"readonly dir unavailable: {raw_dir!r}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise WorkspaceError("READONLY_SYMLINK_REFUSED", f"symlink refused for --readonly-dir: {raw_dir!r}")
    if not stat.S_ISDIR(lst.st_mode):
        raise WorkspaceError("INVALID_READONLY_INPUT", f"--readonly-dir must be a directory: {raw_dir!r}")

    resolved = host_dir.resolve(strict=True)
    if _is_unbounded_home_scope(resolved) or _is_forbidden_sensitive_host_path(resolved, state_root):
        raise WorkspaceError("SENSITIVE_MOUNT_REFUSED", f"refusing sensitive directory: {resolved}")
    if _has_git_checkout_marker(resolved):
        raise WorkspaceError(
            "RAW_GIT_REPO_MOUNT_REFUSED",
            f"raw Git repository directory refused ({resolved}); use --readonly-git-export <alias>=<repo>@<commit>[:<subpath>]",
        )

    dest_dir = readonly_root / alias
    dest_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    public_certs: list[str] = []

    src_root_fd = os.open(host_dir, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        root_st = os.fstat(src_root_fd)
        if (root_st.st_dev, root_st.st_ino) != (lst.st_dev, lst.st_ino):
            raise WorkspaceError("READONLY_TOCTOU_REFUSED", "directory changed while opening")

        def _copy_walk(cur_fd: int, rel_prefix: Path) -> None:
            for name in sorted(os.listdir(cur_fd)):
                if name == ".git":
                    raise WorkspaceError(
                        "RAW_GIT_REPO_MOUNT_REFUSED",
                        f"nested .git entry refused ({rel_prefix / name}); use --readonly-git-export",
                    )
                is_pem = name.lower().endswith(".pem")
                if not is_pem and _is_sensitive_filename(name):
                    raise WorkspaceError(
                        "SENSITIVE_CONTENT_BLOCKED",
                        f"sensitive filename refused in --readonly-dir: {rel_prefix / name}",
                    )
                st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    raise WorkspaceError("READONLY_SYMLINK_REFUSED", f"symlink refused in --readonly-dir: {rel_prefix / name}")
                if st.st_dev != root_st.st_dev:
                    raise WorkspaceError("READONLY_CROSS_DEVICE_REFUSED", f"cross-device entry refused: {rel_prefix / name}")
                rel_path = rel_prefix / name
                if stat.S_ISDIR(st.st_mode):
                    (dest_dir / rel_path).mkdir(mode=0o700, parents=True, exist_ok=True)
                    sub_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
                    try:
                        sub_st = os.fstat(sub_fd)
                        if (sub_st.st_dev, sub_st.st_ino) != (st.st_dev, st.st_ino):
                            raise WorkspaceError("READONLY_TOCTOU_REFUSED", f"dir identity changed: {rel_path}")
                        _copy_walk(sub_fd, rel_path)
                    finally:
                        os.close(sub_fd)
                elif stat.S_ISREG(st.st_mode):
                    if st.st_nlink > 1:
                        raise WorkspaceError("READONLY_HARDLINK_REFUSED", f"hardlink refused: {rel_path}")
                    if st.st_size > max_file_bytes:
                        raise WorkspaceError("READONLY_INPUT_TOO_LARGE", f"file exceeds size limit: {rel_path}")
                    ffd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
                    try:
                        fst = os.fstat(ffd)
                        if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                            raise WorkspaceError("READONLY_TOCTOU_REFUSED", f"file changed during ingest: {rel_path}")
                        file_bytes, _sha, _md5, cert_class = _stream_copy_hash_and_scan(
                            ffd,
                            dest_dir / rel_path,
                            max_file_bytes=max_file_bytes,
                            label=f"readonly-dir:{alias}/{rel_path.as_posix()}",
                            is_pem=is_pem,
                            seal_mode=0o400,
                        )
                    finally:
                        os.close(ffd)
                    running_counts[0] += 1
                    running_counts[1] += file_bytes
                    if running_counts[0] > MAX_READONLY_FILES or running_counts[1] > max_total_bytes:
                        raise WorkspaceError("READONLY_INPUT_TOO_LARGE", "readonly inputs exceeded total file/byte limit")
                    if cert_class is not None:
                        public_certs.append(rel_path.as_posix())
                else:
                    raise WorkspaceError("READONLY_UNSAFE_ENTRY", f"unsupported file type refused: {rel_path}")

        _copy_walk(src_root_fd, Path())
    finally:
        os.close(src_root_fd)

    tree_sha, file_count, total_bytes = compute_tree_snapshot_sha256(dest_dir)
    out: dict[str, Any] = {
        "kind": "dir",
        "alias": alias,
        "source_path": str(resolved),
        "sandbox_path": f"/work/readonly/{alias}",
        "file_count": file_count,
        "total_bytes": total_bytes,
        "tree_sha256": tree_sha,
    }
    if public_certs:
        out["public_x509_certificates"] = sorted(public_certs)
    return out


def _materialize_readonly_inputs(
    readonly_root: Path,
    *,
    readonly_files: list[str],
    readonly_git_exports: list[str],
    readonly_dirs: list[str],
    state_root: Path,
    max_file_bytes: int = MAX_READONLY_FILE_BYTES,
    max_total_bytes: int = MAX_READONLY_TOTAL_BYTES,
) -> tuple[list[dict[str, Any]], str]:
    old_umask = os.umask(0o077)
    try:
        readonly_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    finally:
        os.umask(old_umask)
    seen_aliases: set[str] = set()
    running_counts = [0, 0]  # [files, bytes]
    inputs: list[dict[str, Any]] = []

    for spec in readonly_files:
        alias, src = _parse_alias_spec(spec, "--readonly-file")
        if alias in seen_aliases:
            raise WorkspaceError("INVALID_READONLY_INPUT", f"duplicate readonly alias: {alias!r}")
        seen_aliases.add(alias)
        inputs.append(
            _ingest_readonly_file(
                alias,
                src,
                readonly_root,
                state_root,
                running_counts,
                max_file_bytes=max_file_bytes,
                max_total_bytes=max_total_bytes,
            )
        )

    for spec in readonly_git_exports:
        alias, src = _parse_alias_spec(spec, "--readonly-git-export")
        if alias in seen_aliases:
            raise WorkspaceError("INVALID_READONLY_INPUT", f"duplicate readonly alias: {alias!r}")
        seen_aliases.add(alias)
        inputs.append(
            _ingest_readonly_git_export(
                alias,
                src,
                readonly_root,
                state_root,
                running_counts,
                max_file_bytes=max_file_bytes,
                max_total_bytes=max_total_bytes,
            )
        )

    for spec in readonly_dirs:
        alias, src = _parse_alias_spec(spec, "--readonly-dir")
        if alias in seen_aliases:
            raise WorkspaceError("INVALID_READONLY_INPUT", f"duplicate readonly alias: {alias!r}")
        seen_aliases.add(alias)
        inputs.append(
            _ingest_readonly_dir(
                alias,
                src,
                readonly_root,
                state_root,
                running_counts,
                max_file_bytes=max_file_bytes,
                max_total_bytes=max_total_bytes,
            )
        )

    inputs.sort(key=lambda item: item["alias"])
    _seal_readonly_tree(readonly_root)
    snapshot_sha, _count, _bytes = compute_tree_snapshot_sha256(readonly_root)
    return inputs, snapshot_sha


# ---------------------------------------------------------------------------
# Drive target folder ID binding & rclone helpers
# ---------------------------------------------------------------------------


def _split_and_normalize_drive_target(raw: str) -> tuple[str, str]:
    cleaned = raw.strip()
    if not cleaned or any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise WorkspaceError("INVALID_DRIVE_GRANT", f"invalid drive target: {raw!r}")
    for denied in HARD_DENIED_DRIVE_TOKENS:
        if denied in cleaned:
            raise WorkspaceError(
                "DRIVE_PROTECTED_TARGET_DENIED",
                f"destination references protected target token {denied!r}",
            )
    if ":" not in cleaned:
        raise WorkspaceError("INVALID_DRIVE_GRANT", f"drive target must be '<remote>:<path>': {raw!r}")
    remote, rel = cleaned.split(":", 1)
    if not _VALID_REMOTE_RE.fullmatch(remote):
        raise WorkspaceError("INVALID_DRIVE_GRANT", f"invalid rclone remote name: {remote!r}")
    rel = rel.lstrip("/")
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise WorkspaceError(
            "INVALID_DRIVE_GRANT",
            f"drive target must name a non-root canonical path without traversal: {raw!r}",
        )
    return f"{remote}:", "/".join(parts)


def _rclone_bin(config: StorageConfig) -> str:
    if config.rclone_bin is not None:
        return str(config.rclone_bin)
    found = shutil.which("rclone")
    if not found:
        raise WorkspaceError("RCLONE_UNAVAILABLE", "rclone binary not found on host")
    return found


def _run_rclone(args: list[str], config: StorageConfig) -> tuple[int, str, str]:
    if config.rclone_runner is not None:
        return config.rclone_runner(args)
    cmd = [_rclone_bin(config), *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise WorkspaceError("RCLONE_UNAVAILABLE", f"failed executing rclone: {exc}") from exc
    return proc.returncode, proc.stdout, proc.stderr


def _resolve_drive_folder_id(remote: str, allowed_prefix: str, config: StorageConfig) -> str:
    """Resolve and verify the exact Google Drive folder ID by walking every prefix level."""
    parts = allowed_prefix.split("/")
    cur_folder_id: str | None = None
    for idx, segment in enumerate(parts):
        args = ["lsjson", "--dirs-only", "--no-modtime", "--no-mimetype"]
        if cur_folder_id is not None:
            args.extend(["--drive-root-folder-id", cur_folder_id])
        args.append(remote)
        rc, out, err = _run_rclone(args, config)
        if rc != 0:
            raise WorkspaceError(
                "DRIVE_FOLDER_ID_UNRESOLVED",
                f"rclone lsjson failed resolving {remote}{allowed_prefix!r} at level {idx} "
                f"(rc={rc}): {(err or out).strip()[:300]}",
            )
        try:
            items = json.loads(out or "[]")
        except json.JSONDecodeError as exc:
            raise WorkspaceError("DRIVE_FOLDER_ID_UNRESOLVED", f"invalid rclone lsjson output: {exc}") from exc
        if not isinstance(items, list):
            raise WorkspaceError("DRIVE_FOLDER_ID_UNRESOLVED", "rclone lsjson did not return a JSON list")

        matches = [
            item
            for item in items
            if isinstance(item, dict) and item.get("IsDir") is True and item.get("Name") == segment
        ]
        if not matches:
            raise WorkspaceError(
                "DRIVE_FOLDER_ID_UNRESOLVED",
                f"target folder component {segment!r} not found while resolving {remote}{allowed_prefix!r}",
            )
        if len(matches) > 1:
            raise WorkspaceError(
                "DRIVE_FOLDER_ID_AMBIGUOUS",
                f"multiple folders named {segment!r} at {'/'.join(parts[: idx + 1])!r}; "
                "cannot uniquely bind folder ID",
            )
        folder_id = str(matches[0].get("ID") or "").strip()
        if not folder_id or not _VALID_FOLDER_ID_RE.fullmatch(folder_id):
            raise WorkspaceError(
                "DRIVE_FOLDER_ID_UNRESOLVED",
                f"resolved Drive folder ID is missing or invalid for {segment!r} in {remote}{allowed_prefix!r}",
            )
        if folder_id in HARD_DENIED_DRIVE_TOKENS:
            raise WorkspaceError(
                "DRIVE_PROTECTED_TARGET_DENIED",
                f"resolved folder ID {folder_id!r} is permanently forbidden",
            )
        cur_folder_id = folder_id
    assert cur_folder_id is not None
    return cur_folder_id


def _build_drive_grant(
    raw_prefix: str | None,
    *,
    explicit_folder_id: str | None,
    config: StorageConfig,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> dict[str, Any] | None:
    if not raw_prefix:
        if explicit_folder_id:
            raise WorkspaceError("INVALID_DRIVE_GRANT", "--drive-folder-id requires --drive-grant-prefix")
        return None
    remote, prefix = _split_and_normalize_drive_target(raw_prefix)
    if max_file_bytes < 1 or max_total_bytes < max_file_bytes:
        raise WorkspaceError("INVALID_DRIVE_GRANT", "invalid drive byte limits")
    if explicit_folder_id is not None:
        cleaned_fid = explicit_folder_id.strip()
        if cleaned_fid in HARD_DENIED_DRIVE_TOKENS:
            raise WorkspaceError(
                "DRIVE_PROTECTED_TARGET_DENIED",
                f"folder ID {cleaned_fid!r} is permanently forbidden",
            )
        if not _VALID_FOLDER_ID_RE.fullmatch(cleaned_fid):
            raise WorkspaceError("INVALID_DRIVE_GRANT", f"invalid --drive-folder-id: {explicit_folder_id!r}")
    else:
        cleaned_fid = None

    resolved_fid = _resolve_drive_folder_id(remote, prefix, config)
    if cleaned_fid is not None and resolved_fid != cleaned_fid:
        raise WorkspaceError(
            "DRIVE_FOLDER_ID_MISMATCH",
            f"explicit --drive-folder-id ({cleaned_fid}) does not match live remote folder ID ({resolved_fid})",
        )
    return {
        "remote": remote,
        "allowed_prefix": prefix,
        "target_folder_id": resolved_fid,
        "max_file_bytes": int(max_file_bytes),
        "max_total_bytes": int(max_total_bytes),
        "require_secret_scan": True,
        "allow_symlinks": False,
    }


# ---------------------------------------------------------------------------
# Workspace paths, verification, and bwrap execution
# ---------------------------------------------------------------------------


def _workspace_paths(state_root: Path, workspace_id: str) -> tuple[Path, Path, Path, Path]:
    if not _VALID_ID_RE.fullmatch(workspace_id):
        raise WorkspaceError("INVALID_WORKSPACE_ID", f"invalid workspace_id: {workspace_id!r}")
    ws_dir = state_root / "workspaces" / workspace_id
    return ws_dir, ws_dir / "manifest.json", ws_dir / "audit.jsonl", ws_dir / "lock"


def load_and_verify_workspace(
    config: StorageConfig,
    workspace_id: str,
    *,
    verify_readonly_snapshot: bool = True,
) -> tuple[dict[str, Any], bytes, Path, Path, Path]:
    """Load manifest and verify grant SHA-256, HMAC signatures, and directory identities."""
    _ensure_private_dir(config.state_root, create=False)
    key = read_authority_key(config.state_root)
    _ws_dir, manifest_path, audit_path, lock_path = _workspace_paths(config.state_root, workspace_id)
    record = _read_json_safe(manifest_path)

    if record.get("contract") != CONTRACT or record.get("schema_version") != SCHEMA_VERSION:
        raise WorkspaceError("WORKSPACE_CORRUPT_STATE", "unsupported workspace contract or schema_version")
    if record.get("workspace_id") != workspace_id:
        raise WorkspaceError("WORKSPACE_CORRUPT_STATE", "workspace_id mismatch inside manifest")
    if record.get("owner_uid") != os.getuid():
        raise WorkspaceError("GRANT_AUTH_INVALID", "workspace owner_uid mismatch")
    if type(record.get("record_version")) is not int or record["record_version"] < 1:
        raise WorkspaceError("WORKSPACE_CORRUPT_STATE", "invalid record_version in manifest")

    grant = record.get("grant")
    if not isinstance(grant, dict):
        raise WorkspaceError("WORKSPACE_CORRUPT_STATE", "missing grant object in manifest")
    actual_sha = compute_grant_sha256(grant)
    if record.get("grant_sha256") != actual_sha:
        raise WorkspaceError(
            "GRANT_INTEGRITY_VIOLATION",
            f"immutable grant_sha256 mismatch (recorded={record.get('grant_sha256')}, actual={actual_sha})",
        )

    stored_grant_mac = record.get("grant_mac")
    expected_grant_mac = compute_grant_mac(key, record)
    if not isinstance(stored_grant_mac, str) or not hmac.compare_digest(stored_grant_mac, expected_grant_mac):
        raise WorkspaceError("GRANT_AUTH_INVALID", "workspace grant_mac HMAC verification failed")

    stored_manifest_mac = record.get("manifest_mac")
    expected_manifest_mac = compute_manifest_mac(key, record)
    if not isinstance(stored_manifest_mac, str) or not hmac.compare_digest(
        stored_manifest_mac, expected_manifest_mac
    ):
        raise WorkspaceError("GRANT_AUTH_INVALID", "workspace manifest_mac HMAC verification failed")

    # Verify work_dir identity.
    work_dir = Path(record["work_dir"])
    try:
        st = work_dir.lstat()
    except OSError as exc:
        raise WorkspaceError("WORKSPACE_MISSING", f"workspace work_dir unavailable: {work_dir}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise WorkspaceError("WORKSPACE_UNSAFE_STATE", "workspace work_dir is not a real directory")
    if st.st_uid != os.getuid() or (st.st_dev, st.st_ino) != (record.get("device"), record.get("inode")):
        raise WorkspaceError("WORKSPACE_IDENTITY_CHANGED", "workspace work_dir device/inode/UID changed")

    # Verify readonly_dir identity & optional full tree snapshot.
    readonly_dir = Path(record["readonly_dir"])
    try:
        rst = readonly_dir.lstat()
    except OSError as exc:
        raise WorkspaceError("READONLY_INPUT_TAMPERED", f"workspace readonly_dir unavailable: {readonly_dir}") from exc
    if stat.S_ISLNK(rst.st_mode) or not stat.S_ISDIR(rst.st_mode):
        raise WorkspaceError("READONLY_INPUT_TAMPERED", "workspace readonly_dir is not a real directory")
    if rst.st_uid != os.getuid() or (rst.st_dev, rst.st_ino) != (
        record.get("readonly_device"),
        record.get("readonly_inode"),
    ):
        raise WorkspaceError("READONLY_INPUT_TAMPERED", "workspace readonly_dir device/inode/UID changed")

    if verify_readonly_snapshot:
        actual_ro_sha, _cnt, _tot = compute_tree_snapshot_sha256(readonly_dir)
        if actual_ro_sha != record.get("readonly_snapshot_sha256"):
            raise WorkspaceError(
                "READONLY_INPUT_TAMPERED",
                "materialized readonly input snapshot digest mismatch",
            )

    return record, key, manifest_path, audit_path, lock_path


def _sign_and_write_manifest(manifest_path: Path, record: dict[str, Any], key: bytes) -> None:
    record["record_version"] = int(record.get("record_version", 0)) + 1
    record["grant_mac"] = compute_grant_mac(key, record)
    record["manifest_mac"] = compute_manifest_mac(key, record)
    _atomic_write_json(manifest_path, record)


def verify_bwrap(config: StorageConfig) -> str:
    """Strictly fail-closed /usr/bin/bwrap verification & live probe. Zero fallback."""
    cand_path = config.bwrap_bin
    try:
        st = cand_path.lstat()
    except OSError as exc:
        raise WorkspaceError(
            "SANDBOX_UNAVAILABLE",
            f"fail-closed: bwrap binary unavailable at {cand_path}; unsandboxed fallback is forbidden",
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise WorkspaceError(
            "SANDBOX_UNAVAILABLE",
            f"fail-closed: bwrap must be a regular non-symlink binary: {cand_path}",
        )
    if not config.allow_nonroot_bwrap_for_test and st.st_uid != 0:
        raise WorkspaceError(
            "SANDBOX_UNAVAILABLE",
            f"fail-closed: bwrap must be root-owned (uid={st.st_uid}): {cand_path}",
        )
    if st.st_mode & 0o022:
        raise WorkspaceError(
            "SANDBOX_UNAVAILABLE",
            f"fail-closed: bwrap must not be group/world-writable: {cand_path}",
        )
    if not os.access(cand_path, os.X_OK):
        raise WorkspaceError(
            "SANDBOX_UNAVAILABLE",
            f"fail-closed: bwrap binary is not executable: {cand_path}",
        )

    probe = subprocess.run(
        [
            str(cand_path),
            "--unshare-all",
            "--unshare-net",
            "--new-session",
            "--die-with-parent",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--tmpfs",
            "/",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--",
            "/bin/true",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        raise WorkspaceError(
            "SANDBOX_UNAVAILABLE",
            f"fail-closed: bwrap isolation probe failed (rc={probe.returncode}): {probe.stderr.strip()}",
        )
    return str(cand_path)


def _detect_conda_root() -> Path | None:
    exe = Path(sys.executable).resolve(strict=False)
    for parent in exe.parents:
        if (parent / "conda-meta").is_dir() and (parent / "bin" / "python3").exists():
            return parent
    candidate = Path.home() / "anaconda3"
    if (candidate / "conda-meta").is_dir() and (candidate / "bin" / "python3").exists():
        return candidate.resolve(strict=True)
    return None


def _validate_rel_cwd(rel_cwd: str | None, work_dir: Path) -> str:
    """Validate optional relative subdirectory inside ``work_dir`` without following symlinks."""
    if rel_cwd is None or rel_cwd in {"", "."}:
        return ""
    if any(ch in rel_cwd for ch in ("\x00", "\r", "\n")) or rel_cwd.startswith("/"):
        raise WorkspaceError("INVALID_REL_CWD", f"invalid --rel-cwd: {rel_cwd!r}")
    parts = rel_cwd.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        raise WorkspaceError("INVALID_REL_CWD", f"path traversal refused in --rel-cwd: {rel_cwd!r}")

    root_st = work_dir.lstat()
    cur = work_dir
    for part in parts:
        cur = cur / part
        try:
            st = cur.lstat()
        except OSError as exc:
            raise WorkspaceError("INVALID_REL_CWD", f"--rel-cwd subdirectory does not exist: {rel_cwd!r}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise WorkspaceError("INVALID_REL_CWD", f"--rel-cwd component is not a real directory: {part!r}")
        if st.st_dev != root_st.st_dev:
            raise WorkspaceError("INVALID_REL_CWD", f"--rel-cwd crosses filesystem boundary: {part!r}")
    return "/".join(parts)


def _build_bwrap_argv(
    bwrap_bin: str,
    record: dict[str, Any],
    command: list[str],
    *,
    egress_socket_host_path: Path | None = None,
    rel_cwd: str | None = None,
    codex_transport: CodexModelTransport | None = None,
    codex_probe: bool = False,
) -> list[str]:
    grant = record["grant"]
    work_dir = Path(record["work_dir"])
    home_dir = Path(record["home_dir"])
    readonly_dir = Path(record["readonly_dir"])
    for label, p in (("work_dir", work_dir), ("home_dir", home_dir), ("readonly_dir", readonly_dir)):
        if not p.is_dir() or p.is_symlink():
            raise WorkspaceError("WORKSPACE_MISSING", f"workspace {label} invalid or missing: {p}")

    conda_root = _detect_conda_root()
    path_entries: list[str] = []
    if conda_root is not None:
        path_entries.append(str(conda_root / "bin"))
    path_entries.extend(["/usr/bin", "/bin"])

    egress_client_src = Path(__file__).resolve().with_name("research_egress_client.py")
    if not egress_client_src.is_file():
        raise WorkspaceError("RUNTIME_MISSING", f"sandbox egress client missing: {egress_client_src}")

    argv: list[str] = [
        bwrap_bin,
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--unshare-net",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        ":".join(path_entries),
        "--setenv",
        "HOME",
        "/work/home",
        "--setenv",
        "TMPDIR",
        "/tmp",
        "--setenv",
        "PYTHONNOUSERSITE",
        "1",
        "--setenv",
        "PYTHONDONTWRITEBYTECODE",
        "1",
        "--setenv",
        "RESEARCH_WORKSPACE_ID",
        record["workspace_id"],
        "--setenv",
        "RESEARCH_WORKSPACE_MODE",
        MODE,
        "--setenv",
        "RESEARCH_NETWORK_PROFILE",
        grant["network_profile"],
        "--setenv",
        "PYTHONPATH",
        "/work/runtime",
        "--tmpfs",
        "/",
        "--ro-bind",
        "/usr",
        "/usr",
    ]

    for top in ("bin", "sbin", "lib", "lib64"):
        host_top = Path("/") / top
        if host_top.is_symlink():
            argv.extend(["--symlink", os.readlink(host_top), f"/{top}"])
        elif host_top.is_dir():
            argv.extend(["--ro-bind", str(host_top), f"/{top}"])

    argv.extend(["--dir", "/etc"])
    for etc_rel in (
        "ld.so.cache",
        "ld.so.conf",
        "ld.so.conf.d",
        "ssl",
        "ca-certificates",
        "localtime",
        "alternatives",
        "mime.types",
        "nsswitch.conf",
    ):
        host_etc = Path("/etc") / etc_rel
        if host_etc.exists():
            argv.extend(["--ro-bind", str(host_etc), f"/etc/{etc_rel}"])

    if conda_root is not None:
        argv.extend(["--ro-bind", str(conda_root), str(conda_root)])

    argv.extend(
        [
            "--dir",
            "/work",
            "--dir",
            "/work/runtime",
            "--ro-bind",
            str(egress_client_src),
            "/work/runtime/research_egress_client.py",
            "--ro-bind",
            str(readonly_dir),
            "/work/readonly",
        ]
    )

    if egress_socket_host_path is not None:
        argv.extend(
            [
                "--dir",
                "/run",
                "--bind",
                str(egress_socket_host_path),
                "/run/research-egress.sock",
                "--setenv",
                "RESEARCH_EGRESS_SOCK",
                "/run/research-egress.sock",
            ]
        )

    if codex_probe or codex_transport is not None:
        runtime = Path(__file__).resolve().parent
        argv.extend([
            "--ro-bind", str(runtime / "codex_runtime.py"), "/work/runtime/codex_runtime.py",
            "--ro-bind", str(runtime / "codex_requirements.toml"), "/etc/codex/requirements.toml",
            "--tmpfs", "/codex-home",
        ])
        if codex_transport is not None:
            argv.extend(["--ro-bind", str(codex_transport.auth_file), "/codex-home/auth.json"])
        argv.extend(["--setenv", "CODEX_HOME", "/codex-home"])
        if grant["network_profile"] == "public-data":
            argv.extend([
                "--ro-bind", str(runtime / "codex_public_data.toml"), "/etc/codex/config.toml",
            ])

    if codex_probe:
        argv.extend(["--ro-bind", str(readonly_dir / "fixture-hooks.json"), "/etc/codex/hooks.json"])
    if codex_transport is not None:
        argv.extend(["--ro-bind", str(codex_transport.socket_path), "/run/codex-responses.sock"])

    norm_rel_cwd = _validate_rel_cwd(rel_cwd, work_dir)
    sandbox_chdir = f"/work/research/{norm_rel_cwd}" if norm_rel_cwd else "/work/research"

    argv.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--bind",
            str(home_dir),
            "/work/home",
            "--bind",
            str(work_dir),
            "/work/research",
            "--remount-ro",
            "/",
            "--chdir",
            sandbox_chdir,
            "--",
            *command,
        ]
    )
    return argv


def _kill_process_group_quiet(pid: int) -> None:
    with suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(pid, signal.SIGKILL)


def _spawn_synchronized_bwrap(
    bwrap_argv: list[str],
    *,
    request_id: str,
    config: StorageConfig,
) -> subprocess.Popen[bytes]:
    """Start child in its own PGID with race-free PR_SET_PDEATHSIG + WC bind before execv(bwrap)."""
    ready_r, ready_w = os.pipe()
    go_r, go_w = os.pipe()
    os.set_inheritable(ready_r, False)
    os.set_inheritable(ready_w, True)
    os.set_inheritable(go_r, True)
    os.set_inheritable(go_w, False)

    expected_ppid = os.getpid()
    trampoline = (
        "import ctypes, json, os, signal, sys\n"
        "ready_fd = int(sys.argv[1])\n"
        "go_fd = int(sys.argv[2])\n"
        "expected_ppid = int(sys.argv[3])\n"
        "argv = json.loads(sys.argv[4])\n"
        "try:\n"
        "    ctypes.CDLL('libc.so.6').prctl(1, signal.SIGKILL, 0, 0, 0)\n"
        "except Exception:\n"
        "    pass\n"
        "if os.getppid() != expected_ppid:\n"
        "    raise SystemExit(125)\n"
        "os.write(ready_fd, b'R')\n"
        "os.close(ready_fd)\n"
        "token = os.read(go_fd, 1)\n"
        "os.close(go_fd)\n"
        "if token != b'G' or os.getppid() != expected_ppid:\n"
        "    raise SystemExit(125)\n"
        "os.execv(argv[0], argv)\n"
    )
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            trampoline,
            str(ready_w),
            str(go_r),
            str(expected_ppid),
            json.dumps(bwrap_argv),
        ],
        start_new_session=True,
        pass_fds=(ready_w, go_r),
    )
    os.close(ready_w)
    os.close(go_r)
    try:
        ready = os.read(ready_r, 1)
        if ready != b"R":
            raise WorkspaceError("SANDBOX_LAUNCH_FAILED", "sandbox trampoline failed before PR_SET_PDEATHSIG")
        _run_wc_host_execution(
            ["--action", "bind", "--request-id", request_id, "--holder-pid", str(proc.pid)],
            config,
        )
    except Exception:
        with suppress(OSError):
            os.write(go_w, b"X")
        with suppress(OSError):
            os.close(go_w)
        with suppress(OSError):
            os.close(ready_r)
        _kill_process_group_quiet(proc.pid)
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
        raise

    os.close(ready_r)
    try:
        os.write(go_w, b"G")
    finally:
        os.close(go_w)
    return proc


# ---------------------------------------------------------------------------
# Safe delivery staging & remote verification
# ---------------------------------------------------------------------------


def _stage_single_file(
    parent_fd: int,
    name: str,
    upload_rel: Path,
    staging_root: Path,
    expected_dev: int,
    staged_files: list[dict[str, Any]],
    running_total: list[int],
    *,
    max_file_bytes: int,
    max_total_bytes: int,
    scan_content: bool,
) -> None:
    st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if stat.S_ISLNK(st.st_mode):
        raise WorkspaceError("DELIVER_SYMLINK_REFUSED", f"symlink refused during delivery: {upload_rel}")
    if not stat.S_ISREG(st.st_mode):
        raise WorkspaceError("DELIVER_UNSAFE_FILE_TYPE", f"non-regular file refused: {upload_rel}")
    if st.st_dev != expected_dev:
        raise WorkspaceError("DELIVER_CROSS_DEVICE_REFUSED", f"cross-device file refused: {upload_rel}")
    if st.st_nlink > 1:
        raise WorkspaceError(
            "DELIVER_HARDLINK_REFUSED",
            f"hardlinked file refused (st_nlink={st.st_nlink}): {upload_rel}",
        )
    if st.st_size > max_file_bytes:
        raise WorkspaceError(
            "DELIVER_FILE_TOO_LARGE",
            f"file exceeds max_file_bytes ({st.st_size} > {max_file_bytes}): {upload_rel}",
        )
    is_pem = name.lower().endswith(".pem")
    if not is_pem and _is_sensitive_filename(name):
        raise WorkspaceError("SENSITIVE_CONTENT_BLOCKED", f"sensitive filename refused during delivery: {upload_rel}")

    out_path = staging_root / upload_rel
    fd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=parent_fd)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise WorkspaceError("DELIVER_TOCTOU_REFUSED", f"file identity changed while staging: {upload_rel}")
        try:
            file_bytes, file_sha, file_md5, _cert_class = _stream_copy_hash_and_scan(
                fd,
                out_path,
                max_file_bytes=max_file_bytes,
                label=upload_rel.as_posix(),
                is_pem=is_pem,
                scan_content=scan_content,
                seal_mode=0o600,
            )
        except WorkspaceError as exc:
            if exc.code == "READONLY_INPUT_TOO_LARGE":
                raise WorkspaceError("DELIVER_FILE_TOO_LARGE", exc.reason) from exc
            raise
    finally:
        os.close(fd)

    running_total[0] += file_bytes
    if running_total[0] > max_total_bytes:
        out_path.unlink(missing_ok=True)
        raise WorkspaceError(
            "DELIVER_TOTAL_TOO_LARGE",
            f"delivery total exceeds max_total_bytes ({running_total[0]} > {max_total_bytes})",
        )
    staged_files.append(
        {
            "relative_path": upload_rel.as_posix(),
            "bytes": file_bytes,
            "sha256": file_sha,
            "md5": file_md5,
        }
    )


def _stage_directory_recursive(
    dir_fd: int,
    rel_prefix: Path,
    staging_root: Path,
    expected_dev: int,
    staged_files: list[dict[str, Any]],
    running_total: list[int],
    *,
    max_file_bytes: int,
    max_total_bytes: int,
    scan_content: bool,
) -> None:
    for name in sorted(os.listdir(dir_fd)):
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        rel_entry = rel_prefix / name if rel_prefix.parts else Path(name)
        if stat.S_ISLNK(st.st_mode):
            raise WorkspaceError("DELIVER_SYMLINK_REFUSED", f"symlink refused during delivery: {rel_entry}")
        if st.st_dev != expected_dev:
            raise WorkspaceError("DELIVER_CROSS_DEVICE_REFUSED", f"cross-device entry refused: {rel_entry}")
        if stat.S_ISDIR(st.st_mode):
            child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=dir_fd)
            try:
                _stage_directory_recursive(
                    child_fd,
                    rel_entry,
                    staging_root,
                    expected_dev,
                    staged_files,
                    running_total,
                    max_file_bytes=max_file_bytes,
                    max_total_bytes=max_total_bytes,
                    scan_content=scan_content,
                )
            finally:
                os.close(child_fd)
        elif stat.S_ISREG(st.st_mode):
            _stage_single_file(
                dir_fd,
                name,
                rel_entry,
                staging_root,
                expected_dev,
                staged_files,
                running_total,
                max_file_bytes=max_file_bytes,
                max_total_bytes=max_total_bytes,
                scan_content=scan_content,
            )
        else:
            raise WorkspaceError("DELIVER_UNSAFE_FILE_TYPE", f"unsupported entry in delivery tree: {rel_entry}")


def _safe_walk_and_stage(
    work_dir: Path,
    source_rel: str,
    staging_root: Path,
    *,
    max_file_bytes: int,
    max_total_bytes: int,
    scan_content: bool,
) -> list[dict[str, Any]]:
    if not source_rel or "\x00" in source_rel or source_rel.startswith("/"):
        raise WorkspaceError("DELIVER_INVALID_SOURCE", f"source must be a clean relative path: {source_rel!r}")
    parts = [p for p in source_rel.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise WorkspaceError("DELIVER_INVALID_SOURCE", f"path traversal refused in source: {source_rel!r}")

    root_fd = os.open(work_dir, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    staged_files: list[dict[str, Any]] = []
    running_total = [0]
    try:
        root_stat = os.fstat(root_fd)
        cur_fd = root_fd
        owned_fds: list[int] = []
        try:
            for idx, part in enumerate(parts):
                st = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    raise WorkspaceError(
                        "DELIVER_SYMLINK_REFUSED",
                        f"symlink refused during delivery: {'/'.join(parts[: idx + 1])}",
                    )
                if st.st_dev != root_stat.st_dev:
                    raise WorkspaceError("DELIVER_CROSS_DEVICE_REFUSED", f"cross-device entry refused: {part}")
                if idx < len(parts) - 1:
                    if not stat.S_ISDIR(st.st_mode):
                        raise WorkspaceError("DELIVER_INVALID_SOURCE", f"non-directory component in source: {part}")
                    nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
                    owned_fds.append(nxt)
                    cur_fd = nxt
                else:
                    if stat.S_ISREG(st.st_mode):
                        _stage_single_file(
                            cur_fd,
                            part,
                            Path(part),
                            staging_root,
                            root_stat.st_dev,
                            staged_files,
                            running_total,
                            max_file_bytes=max_file_bytes,
                            max_total_bytes=max_total_bytes,
                            scan_content=scan_content,
                        )
                    elif stat.S_ISDIR(st.st_mode):
                        sub_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
                        owned_fds.append(sub_fd)
                        _stage_directory_recursive(
                            sub_fd,
                            Path(),
                            staging_root,
                            root_stat.st_dev,
                            staged_files,
                            running_total,
                            max_file_bytes=max_file_bytes,
                            max_total_bytes=max_total_bytes,
                            scan_content=scan_content,
                        )
                    else:
                        raise WorkspaceError("DELIVER_UNSAFE_FILE_TYPE", f"unsupported file type for delivery: {source_rel}")
        finally:
            for fd in reversed(owned_fds):
                os.close(fd)
    except FileNotFoundError as exc:
        raise WorkspaceError("DELIVER_SOURCE_MISSING", f"delivery source not found: {source_rel}") from exc
    finally:
        os.close(root_fd)
    return staged_files


def _validate_delivery_destination(dest: str, grant: dict[str, Any]) -> tuple[str, str, str, str]:
    """Return ``(norm_dest, remote, sub_rel, target_folder_id)`` validated against immutable grant."""
    drive_grant = grant.get("drive_delivery_grant")
    if not isinstance(drive_grant, dict):
        raise WorkspaceError("DRIVE_DELIVERY_NOT_GRANTED", "workspace has no drive_delivery_grant")
    remote, rel_path = _split_and_normalize_drive_target(dest)
    allowed_remote = str(drive_grant.get("remote") or "")
    allowed_prefix = str(drive_grant.get("allowed_prefix") or "")
    target_folder_id = str(drive_grant.get("target_folder_id") or "")
    if not target_folder_id or target_folder_id in HARD_DENIED_DRIVE_TOKENS:
        raise WorkspaceError("DRIVE_PROTECTED_TARGET_DENIED", "invalid or protected target_folder_id in grant")
    if remote != allowed_remote:
        raise WorkspaceError(
            "DRIVE_DESTINATION_OUT_OF_SCOPE",
            f"remote {remote!r} does not match immutable grant remote {allowed_remote!r}",
        )
    if rel_path == allowed_prefix:
        sub_rel = ""
    elif rel_path.startswith(allowed_prefix + "/"):
        sub_rel = rel_path[len(allowed_prefix) + 1 :]
    else:
        raise WorkspaceError(
            "DRIVE_DESTINATION_OUT_OF_SCOPE",
            f"destination {remote}{rel_path!r} is outside immutable allowed_prefix {allowed_remote}{allowed_prefix!r}",
        )
    return f"{remote}{rel_path}", remote, sub_rel, target_folder_id


def _list_remote_files(
    remote_target: str,
    target_folder_id: str,
    config: StorageConfig,
    *,
    with_hash: bool = False,
    allow_missing_dir: bool = False,
) -> dict[str, dict[str, Any]]:
    args = ["lsjson", "--files-only", "-R", "--drive-root-folder-id", target_folder_id]
    if with_hash:
        args.append("--hash")
    args.append(remote_target)
    rc, out, err = _run_rclone(args, config)
    if rc != 0:
        if allow_missing_dir and (rc == 3 or "directory not found" in (err or "").lower()):
            return {}
        raise WorkspaceError(
            "DRIVE_REMOTE_INSPECT_FAILED",
            f"rclone lsjson failed for {remote_target!r} (rc={rc}): {(err or out).strip()[:300]}",
        )
    try:
        items = json.loads(out or "[]")
    except json.JSONDecodeError as exc:
        raise WorkspaceError("DRIVE_REMOTE_INSPECT_FAILED", f"invalid rclone lsjson output: {exc}") from exc
    if not isinstance(items, list):
        raise WorkspaceError("DRIVE_REMOTE_INSPECT_FAILED", "rclone lsjson returned non-list")
    by_path: dict[str, dict[str, Any]] = {}
    for item in items:
        if isinstance(item, dict) and not item.get("IsDir") and isinstance(item.get("Path"), str):
            p = item["Path"]
            if p in by_path:
                by_path[p] = {
                    "Path": p,
                    "_duplicate_remote_path": True,
                    "duplicate_count": int(by_path[p].get("duplicate_count", 1)) + 1,
                }
            else:
                by_path[p] = item
    return by_path


def _artifact_manifest(work_dir: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for root, dirs, files in os.walk(work_dir, followlinks=False):
        dirs.sort()
        files.sort()
        for fname in files:
            fpath = Path(root) / fname
            try:
                st = fpath.lstat()
            except OSError:
                continue
            rel = fpath.relative_to(work_dir).as_posix()
            if stat.S_ISLNK(st.st_mode):
                items.append({"path": rel, "kind": "symlink", "size": st.st_size})
            elif stat.S_ISREG(st.st_mode):
                h = hashlib.sha256()
                with fpath.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                items.append({"path": rel, "kind": "file", "size": st.st_size, "sha256": h.hexdigest()})
    return items


# ---------------------------------------------------------------------------
# Privilege escalation guard
# ---------------------------------------------------------------------------


def _check_no_privilege_escalation(
    record: dict[str, Any],
    escalation_args: argparse.Namespace,
    audit_path: Path,
    key: bytes,
) -> None:
    grant = record["grant"]
    violations: list[str] = []

    for raw in getattr(escalation_args, "writable_root", None) or []:
        resolved = str(Path(os.path.expanduser(raw)).resolve(strict=False))
        if resolved not in set(grant["writable_roots"]):
            violations.append(f"writable_root escalation refused: {raw}")

    for flag_attr in ("readonly_mount", "readonly_file", "readonly_git_export", "readonly_dir"):
        for spec in getattr(escalation_args, flag_attr, None) or []:
            violations.append(f"{flag_attr} escalation refused after registration: {spec}")

    req_net = getattr(escalation_args, "network_profile", None)
    if req_net is not None and req_net != grant["network_profile"]:
        violations.append(f"network_profile change refused: {grant['network_profile']} -> {req_net}")

    existing_domains = set(grant["allowed_domains"])
    for dom in getattr(escalation_args, "allow_domain", None) or []:
        norm = dom.strip().rstrip(".").lower()
        if norm not in existing_domains:
            violations.append(f"allowed_domain escalation refused: {dom}")

    req_drive = getattr(escalation_args, "drive_grant_prefix", None)
    if req_drive:
        existing_dg = grant.get("drive_delivery_grant")
        try:
            req_remote, req_pref = _split_and_normalize_drive_target(req_drive)
        except WorkspaceError:
            req_remote, req_pref = "", req_drive
        if not isinstance(existing_dg, dict) or (req_remote, req_pref) != (
            existing_dg.get("remote"),
            existing_dg.get("allowed_prefix"),
        ):
            violations.append(f"drive_delivery_grant escalation refused: {req_drive}")

    req_fid = getattr(escalation_args, "drive_folder_id", None)
    if req_fid:
        existing_dg = grant.get("drive_delivery_grant")
        if not isinstance(existing_dg, dict) or req_fid.strip() != existing_dg.get("target_folder_id"):
            violations.append(f"drive_folder_id escalation refused: {req_fid}")

    if violations:
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": _now_iso(),
                "event": "grant_escalation_refused",
                "workspace_id": record["workspace_id"],
                "grant_sha256": record["grant_sha256"],
                "violations": violations,
            },
        )
        raise WorkspaceError(
            "GRANT_ESCALATION_REFUSED",
            "immutable workspace grant cannot be expanded: " + "; ".join(violations),
        )


# ---------------------------------------------------------------------------
# Core operations (Python API & CLI handlers)
# ---------------------------------------------------------------------------


def _assert_no_symlink_components(path: Path) -> None:
    """Refuse any symlink anywhere along ``path`` (all existing ancestors through target)."""
    if not path.is_absolute():
        raise WorkspaceError("INVALID_WORKSPACE_ROOT", f"workspace_root must be absolute: {path}")
    cur = Path(path.anchor)
    for part in path.parts[1:]:
        cur = cur / part
        try:
            st = cur.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise WorkspaceError("INVALID_WORKSPACE_ROOT", f"cannot inspect workspace_root component {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise WorkspaceError(
                "INVALID_WORKSPACE_ROOT",
                f"workspace_root must not traverse a symlink component: {cur}",
            )


def _check_workspace_path_collision(workspaces_parent: Path, candidate_work_dir: Path, candidate_root: Path) -> None:
    """Under registry.lock, refuse colliding workspace_root or work_dir with any registered/pending workspace."""
    if not workspaces_parent.is_dir():
        return
    for entry in sorted(workspaces_parent.iterdir()):
        if not entry.is_dir() or entry.is_symlink():
            continue
        for fname in ("manifest.json", ".reservation.json"):
            meta_path = entry / fname
            if not meta_path.exists() or meta_path.is_symlink():
                continue
            try:
                data = _read_json_safe(meta_path, require_mode_0600=False)
            except WorkspaceError:
                continue
            other_id = str(data.get("workspace_id") or entry.name)
            other_work = data.get("work_dir")
            other_root = data.get("workspace_root")
            if isinstance(other_work, str) and Path(other_work) == candidate_work_dir:
                raise WorkspaceError(
                    "WORKSPACE_PATH_COLLISION",
                    f"work_dir {candidate_work_dir} is already registered to workspace {other_id!r}",
                )
            if isinstance(other_root, str):
                oroot = Path(other_root)
                if (
                    oroot == candidate_root
                    or oroot.is_relative_to(candidate_root)
                    or candidate_root.is_relative_to(oroot)
                ):
                    raise WorkspaceError(
                        "WORKSPACE_PATH_COLLISION",
                        f"workspace_root {candidate_root} collides with existing workspace {other_id!r} ({oroot})",
                    )
            break


def register_workspace(
    *,
    config: StorageConfig,
    workspace_id: str | None = None,
    name: str = "research",
    workspace_root: str | None = None,
    require_new_root: bool = False,
    client_id: str = "agy",
    readonly_files: list[str] | None = None,
    readonly_git_exports: list[str] | None = None,
    readonly_dirs: list[str] | None = None,
    network_profile: str = "offline",
    allow_domains: list[str] | None = None,
    trusted_tls_ca_paths: list[str] | None = None,
    readonly_max_file_bytes: int = MAX_READONLY_FILE_BYTES,
    readonly_max_total_bytes: int = MAX_READONLY_TOTAL_BYTES,
    egress_max_response_bytes: int = MAX_READONLY_FILE_BYTES,
    drive_grant_prefix: str | None = None,
    drive_folder_id: str | None = None,
    drive_max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    drive_max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    drive_authority_ref: dict[str, Any] | None = None,
    memory_bytes: int = DEFAULT_MEMORY_BYTES,
) -> dict[str, Any]:
    if client_id in FORBIDDEN_CLIENTS or client_id not in ALLOWED_CLIENTS:
        raise WorkspaceError(
            "CLIENT_FORBIDDEN",
            f"client_id {client_id!r} is forbidden for research-workspace (allowed: {sorted(ALLOWED_CLIENTS)})",
        )
    if network_profile not in NETWORK_PROFILES:
        raise WorkspaceError("INVALID_NETWORK_GRANT", f"unsupported network_profile: {network_profile!r}")
    if memory_bytes < 64 * 1024 * 1024:
        raise WorkspaceError("INVALID_MEMORY_GRANT", "memory_bytes must be at least 64 MiB")
    if not (1024 <= readonly_max_file_bytes <= HARD_MAX_READONLY_FILE_BYTES):
        raise WorkspaceError("INVALID_QUOTA", f"readonly_max_file_bytes out of bounds: {readonly_max_file_bytes}")
    if not (readonly_max_file_bytes <= readonly_max_total_bytes <= HARD_MAX_READONLY_TOTAL_BYTES):
        raise WorkspaceError("INVALID_QUOTA", f"readonly_max_total_bytes out of bounds: {readonly_max_total_bytes}")
    if not (1024 <= egress_max_response_bytes <= HARD_MAX_EGRESS_RESPONSE_BYTES):
        raise WorkspaceError("INVALID_QUOTA", f"egress_max_response_bytes out of bounds: {egress_max_response_bytes}")
    if not (1024 <= drive_max_file_bytes <= HARD_MAX_DELIVERY_FILE_BYTES):
        raise WorkspaceError("INVALID_QUOTA", f"drive_max_file_bytes out of bounds: {drive_max_file_bytes}")
    if not (drive_max_file_bytes <= drive_max_total_bytes <= HARD_MAX_DELIVERY_TOTAL_BYTES):
        raise WorkspaceError("INVALID_QUOTA", f"drive_max_total_bytes out of bounds: {drive_max_total_bytes}")
    verified_tls_cas: list[dict[str, Any]] = []
    for raw_ca in trusted_tls_ca_paths or []:
        verified_tls_cas.append(validate_trusted_tls_ca_file(Path(os.path.expanduser(raw_ca))))

    wid = workspace_id or f"rws-{name}-{secrets.token_hex(4)}"
    ws_state_dir, manifest_path, audit_path, _lock_path = _workspace_paths(config.state_root, wid)

    if workspace_root:
        ws_root_raw = Path(os.path.expanduser(workspace_root))
    else:
        ws_root_raw = config.data_root / wid
    if not ws_root_raw.is_absolute():
        raise WorkspaceError("INVALID_WORKSPACE_ROOT", f"workspace_root must be absolute: {ws_root_raw}")
    ws_root = Path(os.path.normpath(str(ws_root_raw)))
    _assert_no_symlink_components(ws_root)
    candidate_work_dir = ws_root / "work"

    # Atomic workspace_id + work_dir reservation under registry.lock (never held across external I/O).
    key = ensure_authority_key(config.state_root)
    registry_lock = config.state_root / "registry.lock"
    reservation_path = ws_state_dir / ".reservation.json"
    with _file_lock(registry_lock):
        ws_parent = ws_state_dir.parent
        _ensure_private_dir(ws_parent, create=True)
        if ws_state_dir.exists() or ws_state_dir.is_symlink():
            raise WorkspaceError("WORKSPACE_ALREADY_EXISTS", f"workspace already registered: {wid}")
        _check_workspace_path_collision(ws_parent, candidate_work_dir, ws_root)
        old_umask = os.umask(0o077)
        try:
            ws_state_dir.mkdir(mode=0o700, exist_ok=False)
        except FileExistsError as exc:
            raise WorkspaceError("WORKSPACE_ALREADY_EXISTS", f"workspace already registered: {wid}") from exc
        finally:
            os.umask(old_umask)
        _atomic_write_json(
            reservation_path,
            {
                "workspace_id": wid,
                "workspace_root": str(ws_root),
                "work_dir": str(candidate_work_dir),
            },
        )

    created_readonly_root: Path | None = None
    try:
        old_umask = os.umask(0o077)
        try:
            try:
                ws_root.mkdir(mode=0o700, parents=True, exist_ok=not require_new_root)
            except FileExistsError as exc:
                raise WorkspaceError("WORKSPACE_ALREADY_EXISTS", f"workspace root already exists: {ws_root}") from exc
            _assert_no_symlink_components(ws_root)
            resolved_root = ws_root.resolve(strict=True)
            if resolved_root != ws_root:
                raise WorkspaceError(
                    "INVALID_WORKSPACE_ROOT",
                    f"workspace_root did not resolve canonically without symlinks: {ws_root}",
                )
            if _is_unbounded_home_scope(resolved_root):
                raise WorkspaceError("INVALID_WORKSPACE_ROOT", "workspace_root must not be home root or ancestor")
            if _touches_governed_git_checkout(resolved_root, config):
                raise WorkspaceError(
                    "GOVERNED_PATH_FORBIDDEN",
                    f"workspace_root must be strictly outside Git/Controller checkouts: {resolved_root}",
                )
            if _is_forbidden_sensitive_host_path(resolved_root, config.state_root):
                raise WorkspaceError("INVALID_WORKSPACE_ROOT", f"workspace_root inside sensitive path: {resolved_root}")
            work_dir = resolved_root / "work"
            home_dir = resolved_root / "home"
            readonly_dir = resolved_root / "readonly"
            if readonly_dir.exists() or readonly_dir.is_symlink():
                raise WorkspaceError("INVALID_WORKSPACE_ROOT", f"readonly directory already exists: {readonly_dir}")
            work_dir.mkdir(mode=0o700, exist_ok=True)
            home_dir.mkdir(mode=0o700, exist_ok=True)
            os.chmod(resolved_root, 0o700)
            os.chmod(work_dir, 0o700)
            os.chmod(home_dir, 0o700)
        finally:
            os.umask(old_umask)

        created_readonly_root = readonly_dir
        readonly_inputs, readonly_snapshot_sha = _materialize_readonly_inputs(
            readonly_dir,
            readonly_files=list(readonly_files or []),
            readonly_git_exports=list(readonly_git_exports or []),
            readonly_dirs=list(readonly_dirs or []),
            state_root=config.state_root,
            max_file_bytes=readonly_max_file_bytes,
            max_total_bytes=readonly_max_total_bytes,
        )
        allowed_domains = _normalize_domains(list(allow_domains or []), network_profile)
        drive_grant = _build_drive_grant(
            drive_grant_prefix,
            explicit_folder_id=drive_folder_id,
            config=config,
            max_file_bytes=drive_max_file_bytes,
            max_total_bytes=drive_max_total_bytes,
        )
        if drive_grant is not None and drive_authority_ref is not None:
            drive_grant["authority_ref"] = dict(drive_authority_ref)

        work_stat = work_dir.lstat()
        ro_stat = readonly_dir.lstat()
        grant: dict[str, Any] = {
            "writable_roots": [str(work_dir)],
            "readonly_inputs": readonly_inputs,
            "network_profile": network_profile,
            "allowed_domains": allowed_domains,
            "drive_delivery_grant": drive_grant,
            "memory_bytes": int(memory_bytes),
        }
        if verified_tls_cas:
            grant["trusted_tls_ca_files"] = verified_tls_cas
        if readonly_max_file_bytes != MAX_READONLY_FILE_BYTES:
            grant["readonly_max_file_bytes"] = int(readonly_max_file_bytes)
        if readonly_max_total_bytes != MAX_READONLY_TOTAL_BYTES:
            grant["readonly_max_total_bytes"] = int(readonly_max_total_bytes)
        if egress_max_response_bytes != MAX_READONLY_FILE_BYTES:
            grant["egress_max_response_bytes"] = int(egress_max_response_bytes)
        grant_sha = compute_grant_sha256(grant)
        now = _now_iso()
        record: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "contract": CONTRACT,
            "record_version": 0,
            "workspace_id": wid,
            "mode": MODE,
            "state": "REGISTERED",
            "created_at": now,
            "updated_at": now,
            "owner_uid": os.getuid(),
            "client_id": client_id,
            "workspace_root": str(resolved_root),
            "work_dir": str(work_dir),
            "home_dir": str(home_dir),
            "readonly_dir": str(readonly_dir),
            "device": work_stat.st_dev,
            "inode": work_stat.st_ino,
            "readonly_device": ro_stat.st_dev,
            "readonly_inode": ro_stat.st_ino,
            "readonly_snapshot_sha256": readonly_snapshot_sha,
            "grant": grant,
            "grant_sha256": grant_sha,
            "active_session": None,
            "active_execution": None,
            "active_delivery": None,
            "executions": [],
            "deliveries": [],
            "archive_manifest": None,
        }
        _sign_and_write_manifest(manifest_path, record, key)
        with suppress(OSError):
            reservation_path.unlink(missing_ok=True)
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": "register",
                "workspace_id": wid,
                "state": "REGISTERED",
                "grant_sha256": grant_sha,
                "readonly_snapshot_sha256": readonly_snapshot_sha,
                "client_id": client_id,
            },
        )
        return {"ok": True, "command": "register", "workspace": record}
    except Exception:
        if created_readonly_root is not None:
            _unseal_and_remove_tree(created_readonly_root)
        with _file_lock(registry_lock):
            shutil.rmtree(ws_state_dir, ignore_errors=True)
        raise


def execute_in_workspace(
    config: StorageConfig,
    workspace_id: str,
    command: list[str],
    *,
    session_id: str,
    run_id: str,
    running_state: str = "ACTIVE",
    event_name: str = "exec",
    escalation_args: argparse.Namespace | None = None,
    timeout_seconds: float | None = None,
    rel_cwd: str | None = None,
    allowed_active_session_id: str | None = None,
    codex_transport: CodexModelTransport | None = None,
    codex_probe: bool = False,
) -> tuple[int, dict[str, Any]]:
    # Step 0: fail-closed bwrap probe BEFORE acquiring workspace claim or WC admission.
    bwrap_bin = verify_bwrap(config)
    _ws_dir, _mpath, _apath, lock_path = _workspace_paths(config.state_root, workspace_id)

    # Step 1 (Lock-Before-Read-And-Claim): verify grant/HMAC/readonly snapshot and claim active_execution.
    with _file_lock(lock_path):
        record, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=True
        )
        if escalation_args is not None:
            _check_no_privilege_escalation(record, escalation_args, audit_path, key)
        if record["state"] == "ARCHIVED":
            raise WorkspaceError("WORKSPACE_ARCHIVED", f"workspace {workspace_id} is ARCHIVED and terminal")
        _require_no_conflicting_active_session(record, allowed_session_id=allowed_active_session_id)
        if record.get("active_execution") is not None or record.get("active_delivery") is not None:
            raise WorkspaceError(
                "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED",
                f"workspace {workspace_id} has an active execution or delivery; wait or run `recover`",
            )
        prior_state = record["state"]
        now = _now_iso()
        record["state"] = running_state
        record["updated_at"] = now
        record["active_execution"] = {
            "phase": "ADMITTING",
            "request_id": None,
            "client_id": record["client_id"],
            "session_id": session_id,
            "run_id": run_id,
            "started_at": now,
            "command": list(command),
            "owner_process": current_process_identity(),
            "child_process": None,
            "pid": None,
        }
        _sign_and_write_manifest(manifest_path, record, key)
        claimed_version = record["record_version"]
        grant = dict(record["grant"])
        work_dir = Path(record["work_dir"])
        client_id = str(record["client_id"])
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": f"{event_name}_claim",
                "workspace_id": workspace_id,
                "state": running_state,
                "session_id": session_id,
                "run_id": run_id,
                "network_profile": grant["network_profile"],
            },
        )

    # Step 2 (outside workspace lock): admit WC host-execution.
    request_id: str | None = None
    try:
        _rc, admit_payload = _run_wc_host_execution(
            [
                "--action",
                "admit",
                "--path",
                str(work_dir),
                "--client-id",
                client_id,
                "--session-id",
                session_id,
                "--run-id",
                run_id,
                "--memory-bytes",
                str(grant["memory_bytes"]),
            ],
            config,
        )
        decision = admit_payload.get("decision", {})
        if decision.get("code") == "RESOURCE_WAIT":
            _run_wc_host_execution(
                [
                    "--action",
                    "cancel",
                    "--path",
                    str(work_dir),
                    "--client-id",
                    client_id,
                    "--session-id",
                    session_id,
                    "--run-id",
                    run_id,
                ],
                config,
                allow_error=True,
            )
            raise WorkspaceError(
                "HOST_RESOURCE_WAIT",
                f"host resource admission waiting: {decision.get('blockers')}",
            )
        request_ids = decision.get("request_ids") or []
        if not request_ids:
            raise WorkspaceError(
                "HOST_EXECUTION_FAILED",
                f"host-execution admit returned no request_id: {admit_payload}",
            )
        request_id = str(request_ids[0])
    except Exception:
        with _file_lock(lock_path):
            cur, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
                config, workspace_id, verify_readonly_snapshot=False
            )
            if (cur.get("active_execution") or {}).get("run_id") == run_id:
                cur["state"] = prior_state if prior_state != "REGISTERED" else "RETAINED"
                cur["active_execution"] = None
                cur["updated_at"] = _now_iso()
                _sign_and_write_manifest(manifest_path, cur, key)
        raise

    # Step 3 (under lock): record request_id & transition to BINDING.
    with _file_lock(lock_path):
        cur, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=False
        )
        if cur["record_version"] != claimed_version or (cur.get("active_execution") or {}).get("run_id") != run_id:
            raise WorkspaceError("WORKSPACE_CONFLICT", "manifest modified unexpectedly during admission")
        cur["active_execution"]["phase"] = "BINDING"
        cur["active_execution"]["request_id"] = request_id
        cur["updated_at"] = _now_iso()
        _sign_and_write_manifest(manifest_path, cur, key)
        claimed_version = cur["record_version"]
        record_for_bwrap = cur

    # Step 4 (outside lock): start egress proxy (if public-data), spawn bwrap, wait, kill PGID.
    egress_tmp_dir: Path | None = None
    egress_ctx: EphemeralEgressProxy | None = None
    proc: subprocess.Popen[bytes] | None = None
    child_rc = 2
    bound = False
    timed_out = False
    try:
        egress_sock: Path | None = None
        if grant["network_profile"] == "public-data":
            trusted_ca_pems: list[str] = []
            for ca_entry in grant.get("trusted_tls_ca_files") or []:
                ca_p = Path(str(ca_entry["path"]))
                live_ca = validate_trusted_tls_ca_file(ca_p, include_pem=True)
                if live_ca["sha256"] != ca_entry.get("sha256"):
                    raise WorkspaceError(
                        "TLS_CA_TAMPERED",
                        f"trusted TLS CA file digest changed since registration: {ca_p}",
                    )
                trusted_ca_pems.append(str(live_ca["pem_data"]))
            egress_tmp_dir = Path(tempfile.mkdtemp(prefix="rws-egress-"))
            os.chmod(egress_tmp_dir, 0o700)
            egress_sock = egress_tmp_dir / "research-egress.sock"
            egress_ctx = EphemeralEgressProxy(
                egress_sock,
                allowed_domains=tuple(grant["allowed_domains"]),
                max_bytes=int(grant.get("egress_max_response_bytes", MAX_READONLY_FILE_BYTES)),
                trusted_ca_pems=tuple(trusted_ca_pems),
                audit_callback=lambda item: _append_audit_chained(
                    audit_path, key, {**item, "workspace_id": workspace_id, "run_id": run_id}
                ),
            )
            egress_ctx.__enter__()

        bwrap_argv = _build_bwrap_argv(
            bwrap_bin,
            record_for_bwrap,
            command,
            egress_socket_host_path=egress_sock,
            rel_cwd=rel_cwd,
            codex_transport=codex_transport,
            codex_probe=codex_probe,
        )
        proc = _spawn_synchronized_bwrap(bwrap_argv, request_id=request_id, config=config)
        bound = True
        child_ident = process_identity_for_pid(proc.pid)

        with _file_lock(lock_path):
            cur, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
                config, workspace_id, verify_readonly_snapshot=False
            )
            if (cur.get("active_execution") or {}).get("run_id") == run_id:
                cur["active_execution"]["phase"] = "RUNNING"
                cur["active_execution"]["pid"] = proc.pid
                cur["active_execution"]["child_process"] = child_ident
                cur["updated_at"] = _now_iso()
                _sign_and_write_manifest(manifest_path, cur, key)

        try:
            if codex_transport is None:
                child_rc = proc.wait(timeout=timeout_seconds)
            else:
                child_rc = codex_transport.wait(proc, timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group_quiet(proc.pid)
            child_rc = proc.wait(timeout=5)
    except Exception:
        if proc is not None:
            _kill_process_group_quiet(proc.pid)
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5)
        if not bound:
            _run_wc_host_execution(["--action", "cancel", "--request-id", request_id], config, allow_error=True)
            with _file_lock(lock_path):
                cur, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
                    config, workspace_id, verify_readonly_snapshot=False
                )
                if (cur.get("active_execution") or {}).get("run_id") == run_id:
                    cur["state"] = "RETAINED"
                    cur["active_execution"] = None
                    cur["updated_at"] = _now_iso()
                    _sign_and_write_manifest(manifest_path, cur, key)
        raise
    finally:
        # Always kill entire child process group so zero background processes survive inside bwrap.
        if proc is not None:
            _kill_process_group_quiet(proc.pid)
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5)
        if egress_ctx is not None:
            egress_ctx.__exit__(None, None, None)
        if egress_tmp_dir is not None:
            shutil.rmtree(egress_tmp_dir, ignore_errors=True)

    # Step 5: mark CLEARING under lock, clear WC outside lock, finalize RETAINED under lock.
    with _file_lock(lock_path):
        cur, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=False
        )
        if (cur.get("active_execution") or {}).get("run_id") == run_id:
            cur["active_execution"]["phase"] = "CLEARING"
            cur["updated_at"] = _now_iso()
            _sign_and_write_manifest(manifest_path, cur, key)

    _rc_clear, clear_payload = _run_wc_host_execution(
        ["--action", "clear", "--request-id", request_id],
        config,
    )
    finished_at = _now_iso()
    summary = {
        "request_id": request_id,
        "client_id": client_id,
        "session_id": session_id,
        "run_id": run_id,
        "pid": proc.pid if proc else None,
        "started_at": now,
        "finished_at": finished_at,
        "exit_code": child_rc,
        "timed_out": timed_out,
        "wc_clear_code": clear_payload.get("decision", {}).get("code"),
    }
    with _file_lock(lock_path):
        cur, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=False
        )
        post_state = "ACTIVE" if cur.get("active_session") is not None else "RETAINED"
        cur["state"] = post_state
        cur["updated_at"] = finished_at
        cur["active_execution"] = None
        cur["executions"].append(summary)
        _sign_and_write_manifest(manifest_path, cur, key)
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": finished_at,
                "event": f"{event_name}_finish",
                "workspace_id": workspace_id,
                "state": post_state,
                "request_id": request_id,
                "exit_code": child_rc,
                "timed_out": timed_out,
                "wc_clear_code": summary["wc_clear_code"],
            },
        )
    if timed_out:
        raise WorkspaceError("EXECUTION_TIMEOUT", f"sandbox execution timed out after {timeout_seconds}s", exit_code=124)
    return child_rc, {"ok": child_rc == 0, "command": event_name, "execution": summary, "state": post_state}


def _reconcile_wc_row(
    request_id: str,
    active_exec: dict[str, Any],
    config: StorageConfig,
) -> dict[str, Any]:
    _rc_i, inspect_payload = _run_wc_host_execution(
        ["--action", "inspect", "--request-id", request_id],
        config,
        allow_error=True,
    )
    rows = inspect_payload.get("decision", {}).get("rows", [])
    wc_row = rows[0] if rows else None
    if wc_row is None:
        if active_exec.get("phase") == "ADMITTING":
            return {"code": "PRE_ADMIT_INTERRUPTED"}
        raise WorkspaceError("RECOVERY_ROW_MISSING", f"WC host_execution row not found: {request_id}")

    wc_state = wc_row.get("state")
    if wc_state in {"WAITING", "RESERVED"}:
        _rc_c, clear_payload = _run_wc_host_execution(["--action", "cancel", "--request-id", request_id], config)
        return clear_payload.get("decision", {})
    if wc_state == "ALLOCATED":
        rc_c, clear_payload = _run_wc_host_execution(
            ["--action", "clear", "--request-id", request_id],
            config,
            allow_error=True,
        )
        if rc_c == 0:
            return clear_payload.get("decision", {})
        holder_sha = wc_row.get("holder_sha256")
        if not holder_sha:
            raise WorkspaceError(
                "RECOVERY_BLOCKED_LIVE_OR_UNCERTAIN",
                f"unable to clear active WC host_execution {request_id}: {clear_payload}",
            )
        terminal = json.dumps(
            {
                "kind": "aw-terminal-record",
                "status": "INTERRUPTED",
                "ended_at": _now_iso(),
                "session_id": active_exec["session_id"],
                "run_id": active_exec["run_id"],
                "end_reason": "signal_or_crash_recovery",
            }
        )
        _rc_t, typed_payload = _run_wc_host_execution(
            [
                "--action",
                "clear",
                "--request-id",
                request_id,
                "--recover-dead-holder",
                "--expected-holder-sha256",
                holder_sha,
                "--terminal-evidence",
                terminal,
            ],
            config,
        )
        return typed_payload.get("decision", {})
    if wc_state in {"RELEASED", "CANCELLED"}:
        return {"code": "ALREADY_SETTLED", "wc_state": wc_state}
    raise WorkspaceError("RECOVERY_BLOCKED_LIVE_OR_UNCERTAIN", f"unexpected WC state: {wc_state!r}")


def recover_workspace(config: StorageConfig, workspace_id: str) -> dict[str, Any]:
    _ws_dir, _mpath, _apath, lock_path = _workspace_paths(config.state_root, workspace_id)

    # Phase 1: lock, inspect, verify dead kernel process identity.
    with _file_lock(lock_path):
        record, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=False
        )
        if record["state"] == "ARCHIVED":
            raise WorkspaceError("WORKSPACE_ARCHIVED", "archived workspace cannot be recovered")
        active_exec = record.get("active_execution")
        active_deliv = record.get("active_delivery")
        active_sess = record.get("active_session")
        if active_exec is None and active_deliv is None and active_sess is None:
            return {
                "ok": True,
                "command": "recover",
                "workspace_id": record["workspace_id"],
                "recovered": False,
                "recovered_session": False,
                "state": record["state"],
                "grant_sha256": record["grant_sha256"],
            }
        if active_exec is not None and (
            is_process_identity_alive(active_exec.get("owner_process"))
            or is_process_identity_alive(active_exec.get("child_process"))
        ):
            raise WorkspaceError(
                "RECOVERY_BLOCKED_LIVE_PROCESS",
                f"refusing recovery: execution process is still alive (run_id={active_exec.get('run_id')})",
            )
        if active_deliv is not None and is_process_identity_alive(active_deliv.get("owner_process")):
            raise WorkspaceError(
                "RECOVERY_BLOCKED_LIVE_PROCESS",
                f"refusing recovery: delivery process is still alive (delivery_id={active_deliv.get('delivery_id')})",
            )
        if active_sess is not None and (
            is_process_identity_alive(active_sess.get("client_process"))
            or is_process_identity_alive(active_sess.get("launcher_process"))
        ):
            raise WorkspaceError(
                "RECOVERY_BLOCKED_LIVE_PROCESS",
                f"refusing recovery: research session process is still alive (session_id={active_sess.get('session_id')})",
            )
        expected_version = record["record_version"]

    # Phase 2 (outside workspace lock): reconcile WC host-execution if execution was active.
    wc_decision: dict[str, Any] = {}
    if active_exec is not None:
        req_id = active_exec.get("request_id")
        if req_id:
            wc_decision = _reconcile_wc_row(str(req_id), active_exec, config)
        else:
            # Crashed in ADMITTING before request_id persisted: inspect by session_id + run_id.
            _rc_i, inspect_payload = _run_wc_host_execution(
                [
                    "--action",
                    "inspect",
                    "--session-id",
                    str(active_exec["session_id"]),
                    "--run-id",
                    str(active_exec["run_id"]),
                ],
                config,
                allow_error=True,
            )
            rows = inspect_payload.get("decision", {}).get("rows", [])
            if rows and rows[0].get("request_id"):
                wc_decision = _reconcile_wc_row(str(rows[0]["request_id"]), active_exec, config)
            else:
                wc_decision = {"code": "PRE_ADMIT_INTERRUPTED"}

    # Phase 3 (under lock with CAS on record_version): clear claims & restore RETAINED.
    now = _now_iso()
    with _file_lock(lock_path):
        cur, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=False
        )
        if cur["record_version"] != expected_version:
            raise WorkspaceError("WORKSPACE_CONFLICT", "workspace state changed during recovery; retry")

        if active_exec is not None:
            cur["active_execution"] = None
            cur["executions"].append(
                {
                    **active_exec,
                    "recovered_at": now,
                    "status": "INTERRUPTED_RECOVERED",
                    "wc_recovery_decision": wc_decision,
                }
            )
        if active_deliv is not None:
            cur["active_delivery"] = None
            interrupted_phase = str(active_deliv.get("phase") or "STAGING")
            cur["deliveries"].append(
                {
                    "receipt_id": active_deliv.get("delivery_id", f"dlv-{secrets.token_hex(6)}"),
                    "at": now,
                    "source": active_deliv.get("source"),
                    "destination": active_deliv.get("destination"),
                    "dry_run": bool(active_deliv.get("dry_run", False)),
                    "status": "PARTIAL_INTERRUPTED",
                    "phase_at_interrupt": interrupted_phase,
                    "recoverable_idempotent": interrupted_phase == "UPLOADING",
                    "files": list(active_deliv.get("files") or []),
                    "grant_sha256": cur["grant_sha256"],
                    "note": "delivery interrupted before completion; never marked DELIVERED",
                }
            )
        if active_sess is not None:
            dead_sid = str(active_sess.get("session_id") or "")
            if dead_sid:
                remove_session_record(config, dead_sid)
            cur["active_session"] = None
        cur["state"] = "RETAINED"
        cur["updated_at"] = now
        _sign_and_write_manifest(manifest_path, cur, key)
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": "recover",
                "workspace_id": cur["workspace_id"],
                "state": "RETAINED",
                "recovered_execution": active_exec is not None,
                "recovered_delivery": active_deliv is not None,
                "recovered_session": active_sess is not None,
                "grant_sha256": cur["grant_sha256"],
                "wc_recovery_code": wc_decision.get("code"),
            },
        )
    return {
        "ok": True,
        "command": "recover",
        "workspace_id": workspace_id,
        "recovered": True,
        "recovered_execution": active_exec is not None,
        "recovered_delivery": active_deliv is not None,
        "recovered_session": active_sess is not None,
        "state": "RETAINED",
        "grant_sha256": cur["grant_sha256"],
        "wc_recovery_decision": wc_decision,
    }


def _verify_drive_grant_authority_active(drive_grant: dict[str, Any], config: StorageConfig) -> None:
    """Enforce revocation propagation from drive-grant/v1 and research-policy/v1 into direct workspace delivery."""
    auth_ref = drive_grant.get("authority_ref")
    if isinstance(auth_ref, dict):
        kind = str(auth_ref.get("kind") or "")
        if kind == "drive-grant/v1":
            from agent_toolchain import artifact_delivery as _ad

            gid = str(auth_ref.get("grant_id") or "")
            gov_root_raw = auth_ref.get("governance_root")
            gcfg = _ad.GovernanceConfig(
                governance_root=Path(str(gov_root_raw)) if gov_root_raw else _ad.default_governance_root(),
                storage=config,
            )
            try:
                grec = _ad.load_and_verify_drive_grant(gcfg, gid, require_active=True, access="write")
            except _ad.GovernanceError as exc:
                raise WorkspaceError(exc.code, exc.reason) from exc
            gbody = grec["grant"]
            if (
                gbody.get("remote") != drive_grant.get("remote")
                or gbody.get("allowed_prefix") != drive_grant.get("allowed_prefix")
                or gbody.get("target_folder_id") != drive_grant.get("target_folder_id")
            ):
                raise WorkspaceError(
                    "GRANT_INTEGRITY_VIOLATION",
                    f"workspace Drive grant disagrees with source drive-grant/v1 {gid!r}",
                )
            return
        if kind == "research-policy/v1":
            from agent_toolchain import research_jobs as _rj

            pid = str(auth_ref.get("policy_id") or "")
            psha = str(auth_ref.get("policy_sha256") or "")
            jroot_raw = auth_ref.get("jobs_state_root")
            jcfg = _rj.JobStorageConfig(
                state_root=Path(str(jroot_raw)) if jroot_raw else _rj.default_jobs_state_root(),
                ws_config=config,
                skip_caller_boundary_check_for_test=True,
            )
            try:
                pol, _k = _rj._load_and_verify_policy(jcfg, pid)
            except _rj.JobError as exc:
                raise WorkspaceError(exc.code, exc.reason) from exc
            if pol.get("status") != "ACTIVE" or pol.get("policy_sha256") != psha:
                raise WorkspaceError(
                    "POLICY_CHANGED_OR_REVOKED",
                    f"source research-policy/v1 {pid!r} was revoked or modified; workspace delivery refused",
                )
            dpg = pol.get("drive_parent_grant") or {}
            from agent_toolchain import artifact_delivery as _ad

            dg_root = dpg.get("governance_root")
            groot = (
                Path(str(dg_root))
                if dg_root
                else (config.governance_root or _ad.default_governance_root())
            )
            gcfg = _ad.GovernanceConfig(governance_root=groot, storage=config)
            if dpg.get("drive_grant_id"):
                try:
                    grec = _ad.load_and_verify_drive_grant(gcfg, str(dpg["drive_grant_id"]), require_active=True, access="write")
                except _ad.GovernanceError as exc:
                    raise WorkspaceError(exc.code, exc.reason) from exc
                gbody = grec["grant"]
                if (
                    gbody.get("remote") != dpg.get("remote")
                    or gbody.get("allowed_prefix") != dpg.get("parent_prefix")
                    or gbody.get("target_folder_id") != dpg.get("parent_folder_id")
                ):
                    raise WorkspaceError(
                        "POLICY_CHANGED_OR_REVOKED",
                        f"linked drive-grant/v1 {dpg['drive_grant_id']!r} disagrees with research-policy/v1 {pid!r}",
                    )
                if "research-workspace" not in set(gbody.get("allowed_modes") or []):
                    raise WorkspaceError(
                        "MODE_NOT_ALLOWED_BY_GRANT",
                        f"linked drive-grant/v1 {dpg['drive_grant_id']!r} does not allow 'research-workspace' mode",
                    )
                return
            # Legacy unlinked research-policy/v1 (drive_grant_id=null): enforce single-source revocation
            # against governance/v1/grants for BOTH the policy parent and the derived workspace target.
            try:
                if dpg.get("remote") and dpg.get("parent_folder_id"):
                    _ad._assert_no_revoked_drive_grant_for_target(
                        gcfg,
                        remote=str(dpg["remote"]),
                        target_folder_id=str(dpg["parent_folder_id"]),
                        prefix=str(dpg.get("parent_prefix") or ""),
                    )
                _ad._assert_no_revoked_drive_grant_for_target(
                    gcfg,
                    remote=str(drive_grant.get("remote") or ""),
                    target_folder_id=str(drive_grant.get("target_folder_id") or ""),
                    prefix=str(drive_grant.get("allowed_prefix") or ""),
                )
            except _ad.GovernanceError as exc:
                raise WorkspaceError(exc.code, exc.reason) from exc
            return

    # Belt-and-suspenders: for direct legacy workspace grants without authority_ref, refuse if
    # governance/v1/grants has matching grants for this exact (remote, target_folder_id/prefix) and ALL are REVOKED.
    from agent_toolchain import artifact_delivery as _ad

    default_gov = config.governance_root or _ad.default_governance_root()
    if (default_gov / "grants").is_dir() and (default_gov / ".authority.key").is_file():
        gcfg = _ad.GovernanceConfig(governance_root=default_gov, storage=config)
        try:
            _ad._assert_no_revoked_drive_grant_for_target(
                gcfg,
                remote=str(drive_grant.get("remote") or ""),
                target_folder_id=str(drive_grant.get("target_folder_id") or ""),
                prefix=str(drive_grant.get("allowed_prefix") or ""),
            )
        except _ad.GovernanceError as exc:
            raise WorkspaceError(exc.code, exc.reason) from exc


def deliver_from_workspace(
    config: StorageConfig,
    workspace_id: str,
    *,
    source: str,
    destination: str,
    dry_run: bool = False,
) -> dict[str, Any]:
    _ws_dir, _mpath, _apath, lock_path = _workspace_paths(config.state_root, workspace_id)
    delivery_id = f"dlv-{secrets.token_hex(6)}"

    # Phase 1: lock, verify, validate destination scope, claim active_delivery.
    with _file_lock(lock_path):
        record, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=False
        )
        if record["state"] == "ARCHIVED":
            raise WorkspaceError("WORKSPACE_ARCHIVED", "archived workspace cannot deliver artifacts")
        _require_no_conflicting_active_session(record)
        if record.get("active_execution") is not None or record.get("active_delivery") is not None:
            raise WorkspaceError(
                "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED",
                "cannot deliver while another execution or delivery is active",
            )
        grant = record["grant"]
        try:
            norm_dest, remote, sub_rel, target_folder_id = _validate_delivery_destination(destination, grant)
            _verify_drive_grant_authority_active(dict(grant["drive_delivery_grant"]), config)
        except WorkspaceError as exc:
            _append_audit_chained(
                audit_path,
                key,
                {
                    "at": _now_iso(),
                    "event": "deliver_refused",
                    "workspace_id": record["workspace_id"],
                    "destination": destination,
                    "code": exc.code,
                    "reason": exc.reason,
                },
            )
            raise

        drive_grant = dict(grant["drive_delivery_grant"])
        work_dir = Path(record["work_dir"])
        grant_sha = str(record["grant_sha256"])
        now = _now_iso()
        record["active_delivery"] = {
            "delivery_id": delivery_id,
            "phase": "STAGING",
            "source": source,
            "destination": norm_dest,
            "target_folder_id": target_folder_id,
            "dry_run": bool(dry_run),
            "started_at": now,
            "owner_process": current_process_identity(),
        }
        record["updated_at"] = now
        _sign_and_write_manifest(manifest_path, record, key)
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": "deliver_claim",
                "workspace_id": workspace_id,
                "delivery_id": delivery_id,
                "destination": norm_dest,
                "target_folder_id": target_folder_id,
                "dry_run": bool(dry_run),
            },
        )

    def _clear_delivery_claim_on_refusal(exc: WorkspaceError) -> None:
        with _file_lock(lock_path):
            cur, key_l, mpath_l, apath_l, _lp = load_and_verify_workspace(
                config, workspace_id, verify_readonly_snapshot=False
            )
            if (cur.get("active_delivery") or {}).get("delivery_id") == delivery_id:
                cur["active_delivery"] = None
                cur["updated_at"] = _now_iso()
                _sign_and_write_manifest(mpath_l, cur, key_l)
            _append_audit_chained(
                apath_l,
                key_l,
                {
                    "at": _now_iso(),
                    "event": "deliver_refused",
                    "workspace_id": workspace_id,
                    "delivery_id": delivery_id,
                    "source": source,
                    "destination": norm_dest,
                    "code": exc.code,
                    "reason": exc.reason,
                },
            )

    staging_root = Path(tempfile.mkdtemp(prefix="rws-deliver-stage-"))
    os.chmod(staging_root, 0o700)
    try:
        try:
            staged_files = _safe_walk_and_stage(
                work_dir,
                source,
                staging_root,
                max_file_bytes=int(drive_grant["max_file_bytes"]),
                max_total_bytes=int(drive_grant["max_total_bytes"]),
                scan_content=bool(drive_grant.get("require_secret_scan", True)),
            )
            if not staged_files:
                raise WorkspaceError("DELIVER_EMPTY_SOURCE", f"no regular files found under {source!r}")

            # Re-verify remote target folder ID matches immutable grant (blocks folder rename/swap).
            live_folder_id = _resolve_drive_folder_id(remote, str(drive_grant["allowed_prefix"]), config)
            if live_folder_id != target_folder_id:
                raise WorkspaceError(
                    "DRIVE_FOLDER_ID_MISMATCH",
                    f"remote folder ID changed ({live_folder_id!r} != {target_folder_id!r})",
                )

            remote_target = f"{remote}{sub_rel}"
            existing_remote = _list_remote_files(
                remote_target,
                target_folder_id,
                config,
                with_hash=True,
                allow_missing_dir=True,
            )
            ambiguous = sorted(
                item["relative_path"]
                for item in staged_files
                if isinstance(existing_remote.get(item["relative_path"]), dict)
                and existing_remote[item["relative_path"]].get("_duplicate_remote_path") is True
            )
            if ambiguous:
                raise WorkspaceError(
                    "DRIVE_REMOTE_AMBIGUOUS",
                    f"duplicate remote files with identical path exist on Drive: {', '.join(ambiguous[:10])}",
                )
            conflicts = sorted(
                item["relative_path"]
                for item in staged_files
                if item["relative_path"] in existing_remote
            )
            if conflicts:
                # Allow idempotent recovery/resume ONLY when the MOST RECENT non-dry-run delivery for
                # this exact (source, norm_dest) was a recoverable interrupted/partial real upload
                # whose recorded file manifest matches every staged file AND every existing remote
                # conflict matches exact Size + MD5!
                matching_real = [
                    d
                    for d in (record.get("deliveries") or [])
                    if isinstance(d, dict)
                    and not d.get("dry_run")
                    and d.get("source") == source
                    and d.get("destination") == norm_dest
                ]
                last_real = matching_real[-1] if matching_real else None
                last_status = last_real.get("status") if isinstance(last_real, dict) else None
                last_has_files = isinstance(last_real, dict) and isinstance(last_real.get("files"), list) and bool(last_real.get("files"))
                last_recoverable = (
                    not dry_run
                    and last_has_files
                    and (
                        (last_status == "PARTIAL_INTERRUPTED" and last_real.get("recoverable_idempotent") is True)
                        or last_status == "PARTIAL_FAILED"
                    )
                )
                if last_recoverable and isinstance(last_real, dict):
                    prev_map = {
                        str(f.get("relative_path")): (f.get("bytes"), f.get("sha256"), f.get("md5"))
                        for f in last_real["files"]
                        if isinstance(f, dict)
                    }
                    cur_map = {
                        item["relative_path"]: (item["bytes"], item["sha256"], item["md5"])
                        for item in staged_files
                    }
                    if prev_map != cur_map:
                        last_recoverable = False

                if last_recoverable:
                    reconciled_ok: list[dict[str, Any]] = []
                    missing_rels: list[str] = []
                    conflict_mismatch = False
                    for item in staged_files:
                        rel = item["relative_path"]
                        rem_entry = existing_remote.get(rel)
                        if rem_entry is None:
                            missing_rels.append(rel)
                            continue
                        if rem_entry.get("_duplicate_remote_path") is True:
                            conflict_mismatch = True
                            break
                        rem_hashes = rem_entry.get("Hashes") or {}
                        rem_md5 = str(rem_hashes.get("md5") or rem_hashes.get("MD5") or "").strip().lower()
                        if rem_entry.get("Size") != item["bytes"] or not rem_md5 or rem_md5 != item["md5"]:
                            conflict_mismatch = True
                            break
                        reconciled_ok.append(
                            {**item, "remote_id": rem_entry.get("ID"), "remote_md5": rem_md5}
                        )
                    if not conflict_mismatch and not missing_rels and len(reconciled_ok) == len(staged_files):
                        finished_at = _now_iso()
                        receipt = {
                            "receipt_id": delivery_id,
                            "at": finished_at,
                            "status": "VERIFIED_DELIVERED",
                            "recovered_idempotently": True,
                            "source": source,
                            "destination": norm_dest,
                            "target_folder_id": target_folder_id,
                            "dry_run": False,
                            "copy_returncode": 0,
                            "files": staged_files,
                            "verified_files": reconciled_ok,
                            "unverified_files": [],
                            "grant_sha256": grant_sha,
                            "rclone_stderr_summary": "reconciled existing remote file matching exact Size and MD5 after interrupted delivery",
                        }
                        with _file_lock(lock_path):
                            cur, key_l, mpath_l, apath_l, _lp = load_and_verify_workspace(
                                config, workspace_id, verify_readonly_snapshot=False
                            )
                            cur["active_delivery"] = None
                            cur["deliveries"].append(receipt)
                            cur["state"] = "DELIVERED"
                            cur["updated_at"] = finished_at
                            _sign_and_write_manifest(mpath_l, cur, key_l)
                            _append_audit_chained(
                                apath_l,
                                key_l,
                                {
                                    "at": finished_at,
                                    "event": "deliver_idempotent_reconciled",
                                    "workspace_id": workspace_id,
                                    "state": "DELIVERED",
                                    "receipt_id": delivery_id,
                                    "destination": norm_dest,
                                    "target_folder_id": target_folder_id,
                                    "verified_count": len(reconciled_ok),
                                },
                            )
                        return {"ok": True, "command": "deliver", "state": "DELIVERED", "receipt": receipt}
                    if not conflict_mismatch and missing_rels:
                        # Partial multi-file resume: remove already-verified files from staging_root
                        # so rclone uploads ONLY the missing files, then full readback verifies all.
                        for already_ok in reconciled_ok:
                            (staging_root / already_ok["relative_path"]).unlink(missing_ok=True)
                    else:
                        raise WorkspaceError(
                            "DRIVE_OVERWRITE_REFUSED",
                            f"refusing unauthorized overwrite of existing remote files: {', '.join(conflicts[:10])}",
                        )
                else:
                    raise WorkspaceError(
                        "DRIVE_OVERWRITE_REFUSED",
                        f"refusing unauthorized overwrite of existing remote files: {', '.join(conflicts[:10])}",
                    )
        except WorkspaceError as exc:
            _clear_delivery_claim_on_refusal(exc)
            raise

        # Update phase to UPLOADING (with staged_files hash list!) under lock BEFORE rclone copy.
        if not dry_run:
            with _file_lock(lock_path):
                cur, key_l, mpath_l, _ap, _lp = load_and_verify_workspace(
                    config, workspace_id, verify_readonly_snapshot=False
                )
                if (cur.get("active_delivery") or {}).get("delivery_id") == delivery_id:
                    cur["active_delivery"]["phase"] = "UPLOADING"
                    cur["active_delivery"]["files"] = staged_files
                    cur["updated_at"] = _now_iso()
                    _sign_and_write_manifest(mpath_l, cur, key_l)

        rclone_args = [
            "copy",
            "--drive-root-folder-id",
            target_folder_id,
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

        copy_rc, copy_out, copy_err = _run_rclone(rclone_args, config)
        summary_text = (copy_err or copy_out).strip()[:400]

        if dry_run:
            if copy_rc != 0:
                exc = WorkspaceError(
                    "RCLONE_DELIVERY_FAILED",
                    f"rclone copy --dry-run failed (rc={copy_rc}): {summary_text}",
                )
                _clear_delivery_claim_on_refusal(exc)
                raise exc

            finished_at = _now_iso()
            receipt: dict[str, Any] = {
                "receipt_id": delivery_id,
                "at": finished_at,
                "status": "DRY_RUN",
                "source": source,
                "destination": norm_dest,
                "target_folder_id": target_folder_id,
                "dry_run": True,
                "files": staged_files,
                "grant_sha256": grant_sha,
                "rclone_stderr_summary": summary_text,
            }
            with _file_lock(lock_path):
                cur, key_l, mpath_l, apath_l, _lp = load_and_verify_workspace(
                    config, workspace_id, verify_readonly_snapshot=False
                )
                cur["active_delivery"] = None
                cur["deliveries"].append(receipt)
                # DRY_RUN NEVER transitions state to DELIVERED!
                cur["updated_at"] = finished_at
                _sign_and_write_manifest(mpath_l, cur, key_l)
                _append_audit_chained(
                    apath_l,
                    key_l,
                    {
                        "at": finished_at,
                        "event": "deliver_dry_run",
                        "workspace_id": workspace_id,
                        "state": cur["state"],
                        "receipt_id": delivery_id,
                        "destination": norm_dest,
                        "target_folder_id": target_folder_id,
                        "file_count": len(staged_files),
                    },
                )
            return {"ok": True, "command": "deliver", "state": cur["state"], "receipt": receipt}

        # Real upload: always perform remote integrity readback (Size + MD5) before claiming DELIVERED.
        readback_error: str | None = None
        remote_after: dict[str, dict[str, Any]] = {}
        try:
            remote_after = _list_remote_files(
                remote_target,
                target_folder_id,
                config,
                with_hash=True,
                allow_missing_dir=True,
            )
        except WorkspaceError as exc:
            readback_error = exc.reason

        verified_files: list[dict[str, Any]] = []
        unverified_files: list[dict[str, Any]] = []
        for item in staged_files:
            rel = item["relative_path"]
            remote_entry = remote_after.get(rel)
            if remote_entry is None:
                unverified_files.append({**item, "verify_error": readback_error or "missing_on_remote"})
                continue
            if remote_entry.get("_duplicate_remote_path") is True:
                unverified_files.append({**item, "verify_error": "duplicate_remote_path_ambiguous"})
                continue
            remote_size = remote_entry.get("Size")
            hashes = remote_entry.get("Hashes") or {}
            remote_md5 = str(hashes.get("md5") or hashes.get("MD5") or "").strip().lower()
            if remote_size != item["bytes"]:
                unverified_files.append(
                    {**item, "verify_error": f"size_mismatch (remote={remote_size}, local={item['bytes']})"}
                )
            elif not remote_md5 or remote_md5 != item["md5"]:
                unverified_files.append(
                    {**item, "verify_error": f"md5_mismatch (remote={remote_md5!r}, local={item['md5']!r})"}
                )
            else:
                verified_files.append({**item, "remote_id": remote_entry.get("ID"), "remote_md5": remote_md5})

        fully_verified = (
            copy_rc == 0
            and readback_error is None
            and len(verified_files) == len(staged_files)
            and not unverified_files
        )
        finished_at = _now_iso()
        status_str = "VERIFIED_DELIVERED" if fully_verified else "PARTIAL_FAILED"
        receipt = {
            "receipt_id": delivery_id,
            "at": finished_at,
            "status": status_str,
            "source": source,
            "destination": norm_dest,
            "target_folder_id": target_folder_id,
            "dry_run": False,
            "copy_returncode": copy_rc,
            "files": staged_files,
            "verified_files": verified_files,
            "unverified_files": unverified_files,
            "grant_sha256": grant_sha,
            "rclone_stderr_summary": summary_text,
        }
        with _file_lock(lock_path):
            cur, key_l, mpath_l, apath_l, _lp = load_and_verify_workspace(
                config, workspace_id, verify_readonly_snapshot=False
            )
            cur["active_delivery"] = None
            cur["deliveries"].append(receipt)
            if fully_verified:
                cur["state"] = "DELIVERED"
            cur["updated_at"] = finished_at
            _sign_and_write_manifest(mpath_l, cur, key_l)
            _append_audit_chained(
                apath_l,
                key_l,
                {
                    "at": finished_at,
                    "event": "deliver_verified" if fully_verified else "deliver_partial_failed",
                    "workspace_id": workspace_id,
                    "state": cur["state"],
                    "receipt_id": delivery_id,
                    "status": status_str,
                    "destination": norm_dest,
                    "target_folder_id": target_folder_id,
                    "verified_count": len(verified_files),
                    "unverified_count": len(unverified_files),
                },
            )

        if not fully_verified:
            err_code = "RCLONE_DELIVERY_FAILED" if copy_rc != 0 else "DRIVE_DELIVERY_VERIFICATION_FAILED"
            raise WorkspaceError(
                err_code,
                f"delivery not verified (status={status_str}, verified={len(verified_files)}/{len(staged_files)}, rc={copy_rc})",
            )
        return {"ok": True, "command": "deliver", "state": "DELIVERED", "receipt": receipt}
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)


def retain_workspace(config: StorageConfig, workspace_id: str, *, note: str = "") -> dict[str, Any]:
    _ws_dir, _mpath, _apath, lock_path = _workspace_paths(config.state_root, workspace_id)
    now = _now_iso()
    with _file_lock(lock_path):
        record, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=False
        )
        if record["state"] == "ARCHIVED":
            raise WorkspaceError("WORKSPACE_ARCHIVED", "archived workspace cannot transition back to RETAINED")
        _require_no_conflicting_active_session(record)
        if record.get("active_execution") is not None or record.get("active_delivery") is not None:
            raise WorkspaceError("WORKSPACE_BUSY_OR_RECOVERY_REQUIRED", "cannot retain while execution or delivery is active")
        record["state"] = "RETAINED"
        record["updated_at"] = now
        _sign_and_write_manifest(manifest_path, record, key)
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": "retain",
                "workspace_id": record["workspace_id"],
                "state": "RETAINED",
                "note": note,
            },
        )
    return {"ok": True, "command": "retain", "workspace_id": workspace_id, "state": "RETAINED"}


def archive_workspace(config: StorageConfig, workspace_id: str) -> dict[str, Any]:
    _ws_dir, _mpath, _apath, lock_path = _workspace_paths(config.state_root, workspace_id)
    now = _now_iso()
    with _file_lock(lock_path):
        record, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=False
        )
        if record["state"] == "ARCHIVED":
            raise WorkspaceError(
                "WORKSPACE_ARCHIVED",
                f"workspace {workspace_id} is already ARCHIVED and terminal",
            )
        _require_no_conflicting_active_session(record)
        if record.get("active_execution") is not None or record.get("active_delivery") is not None:
            raise WorkspaceError(
                "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED",
                "cannot archive while execution or delivery is active; recover first",
            )
        work_dir = Path(record["work_dir"])
        manifest = _artifact_manifest(work_dir) if work_dir.is_dir() else []
        record["state"] = "ARCHIVED"
        record["updated_at"] = now
        record["archive_manifest"] = {
            "archived_at": now,
            "file_count": len(manifest),
            "manifest_sha256": hashlib.sha256(canonical_json_bytes(manifest)).hexdigest(),
            "files": manifest,
        }
        _sign_and_write_manifest(manifest_path, record, key)
        if work_dir.is_dir():
            _seal_readonly_tree(work_dir)
        _append_audit_chained(
            audit_path,
            key,
            {
                "at": now,
                "event": "archive",
                "workspace_id": record["workspace_id"],
                "state": "ARCHIVED",
                "file_count": len(manifest),
                "manifest_sha256": record["archive_manifest"]["manifest_sha256"],
            },
        )
    return {
        "ok": True,
        "command": "archive",
        "workspace_id": workspace_id,
        "state": "ARCHIVED",
        "archive_manifest": record["archive_manifest"],
    }


def inspect_workspace(config: StorageConfig, workspace_id: str) -> dict[str, Any]:
    _ws_dir, _mpath, _apath, lock_path = _workspace_paths(config.state_root, workspace_id)
    with _file_lock(lock_path):
        record, key, _manifest_path, audit_path, _lp = load_and_verify_workspace(
            config, workspace_id, verify_readonly_snapshot=True
        )
        audit_events = verify_audit_log(audit_path, key)
    wc_active = None
    active_exec = record.get("active_execution")
    if isinstance(active_exec, dict) and active_exec.get("request_id"):
        _rc, payload = _run_wc_host_execution(
            ["--action", "inspect", "--request-id", str(active_exec["request_id"])],
            config,
            allow_error=True,
        )
        wc_active = payload.get("decision", {}).get("rows", [])
    return {
        "ok": True,
        "command": "inspect",
        "grant_verified": True,
        "grant_mac_verified": True,
        "readonly_snapshot_verified": True,
        "audit_chain_verified": True,
        "workspace": record,
        "wc_active_host_execution": wc_active,
        "audit_event_count": len(audit_events),
        "audit_events": audit_events,
    }


def resume_workspace(
    config: StorageConfig,
    workspace_id: str,
    command: list[str],
    *,
    session_id: str | None = None,
    run_id: str | None = None,
    escalation_args: argparse.Namespace | None = None,
    timeout_seconds: float | None = None,
) -> tuple[int, dict[str, Any]]:
    _ws_dir, _mpath, _apath, lock_path = _workspace_paths(config.state_root, workspace_id)
    if not command:
        now = _now_iso()
        with _file_lock(lock_path):
            record, key, manifest_path, audit_path, _lp = load_and_verify_workspace(
                config, workspace_id, verify_readonly_snapshot=True
            )
            if record["state"] == "ARCHIVED":
                raise WorkspaceError("WORKSPACE_ARCHIVED", "archived workspace cannot be resumed")
            if escalation_args is not None:
                _check_no_privilege_escalation(record, escalation_args, audit_path, key)
            _require_no_conflicting_active_session(record)
            if record.get("active_execution") is not None or record.get("active_delivery") is not None:
                raise WorkspaceError(
                    "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED",
                    "workspace has an unsettled active execution or delivery; run `recover` first",
                )
            record["state"] = "RESUMED"
            record["updated_at"] = now
            _sign_and_write_manifest(manifest_path, record, key)
            _append_audit_chained(
                audit_path,
                key,
                {
                    "at": now,
                    "event": "resume",
                    "workspace_id": record["workspace_id"],
                    "state": "RESUMED",
                    "grant_sha256": record["grant_sha256"],
                },
            )
        return 0, {
            "ok": True,
            "command": "resume",
            "workspace_id": workspace_id,
            "state": "RESUMED",
            "grant_sha256": record["grant_sha256"],
            "grant": record["grant"],
        }

    sid = session_id or f"rws-resume-{secrets.token_hex(6)}"
    rid = run_id or f"rws-run-{secrets.token_hex(6)}"
    return execute_in_workspace(
        config,
        workspace_id,
        command,
        session_id=sid,
        run_id=rid,
        running_state="RESUMED",
        event_name="resume_exec",
        escalation_args=escalation_args,
        timeout_seconds=timeout_seconds,
    )


def session_exec_command(
    config: StorageConfig,
    *,
    session_id: str,
    b64_cmd: str,
    start_pid: int | None = None,
    timeout_seconds: float | None = None,
    rel_cwd: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Execute one base64 shell command inside the sandbox after verifying /proc session lineage."""
    session = find_matching_ancestor_session(
        config,
        start_pid=start_pid,
        expected_session_id=session_id,
        prune_dead=False,
    )
    if session is None:
        raise WorkspaceError("SESSION_AUTH_INVALID", f"no verified ancestor session for {session_id!r}")
    try:
        decoded_bytes = base64.b64decode(b64_cmd.encode("ascii"), validate=True)
        decoded_cmd = decoded_bytes.decode("utf-8")
    except (ValueError, UnicodeError) as exc:
        raise WorkspaceError("INVALID_COMMAND", f"invalid base64 command payload: {exc}") from exc
    if not decoded_cmd or "\x00" in decoded_cmd:
        raise WorkspaceError("INVALID_COMMAND", "decoded shell command must be non-empty without NUL bytes")

    workspace_id = str(session["workspace_id"])
    # Cross-check session grant digest, active_session, and ARCHIVED state against live manifest.
    record, _key, _mp, _ap, _lp = load_and_verify_workspace(
        config, workspace_id, verify_readonly_snapshot=True
    )
    if record["state"] == "ARCHIVED":
        raise WorkspaceError("WORKSPACE_ARCHIVED", f"workspace {workspace_id!r} is ARCHIVED")
    if record["grant_sha256"] != session.get("grant_sha256"):
        raise WorkspaceError("SESSION_AUTH_INVALID", "session grant_sha256 does not match workspace manifest")
    if session.get("require_active_session") is True:
        active_sess = record.get("active_session")
        if not isinstance(active_sess, dict) or active_sess.get("session_id") != session_id:
            raise WorkspaceError(
                "SESSION_AUTH_INVALID",
                f"workspace {workspace_id!r} active_session does not match session {session_id!r}",
            )

    run_id = f"rws-sexec-{secrets.token_hex(6)}"
    return execute_in_workspace(
        config,
        workspace_id,
        ["/bin/sh", "-c", decoded_cmd],
        session_id=session_id,
        run_id=run_id,
        running_state="ACTIVE",
        event_name="session_exec",
        timeout_seconds=timeout_seconds,
        rel_cwd=rel_cwd,
        allowed_active_session_id=session_id,
    )


# ---------------------------------------------------------------------------
# Public CLI (ZERO bypass flags or env overrides!)
# ---------------------------------------------------------------------------


def _add_escalation_guard_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--writable-root", action="append", default=[])
    parser.add_argument("--readonly-mount", action="append", default=[])
    parser.add_argument("--readonly-file", action="append", default=[])
    parser.add_argument("--readonly-git-export", action="append", default=[])
    parser.add_argument("--readonly-dir", action="append", default=[])
    parser.add_argument("--network-profile", choices=NETWORK_PROFILES, default=None)
    parser.add_argument("--allow-domain", action="append", default=[])
    parser.add_argument("--drive-grant-prefix", default=None)
    parser.add_argument("--drive-folder-id", default=None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="research-workspace", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"research-workspace {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_reg = sub.add_parser("register", help="register an isolated Research Workspace with immutable grant")
    p_reg.add_argument("--name", default="research")
    p_reg.add_argument("--workspace-id")
    p_reg.add_argument("--workspace-root", "--research-dir", dest="workspace_root", default=None)
    p_reg.add_argument("--client-id", default="agy")
    p_reg.add_argument("--readonly-file", action="append", default=[])
    p_reg.add_argument("--readonly-git-export", action="append", default=[])
    p_reg.add_argument("--readonly-dir", action="append", default=[])
    p_reg.add_argument("--network-profile", choices=NETWORK_PROFILES, default="offline")
    p_reg.add_argument("--allow-domain", action="append", default=[])
    p_reg.add_argument("--trusted-tls-ca", action="append", default=[])
    p_reg.add_argument("--readonly-max-file-bytes", type=int, default=MAX_READONLY_FILE_BYTES)
    p_reg.add_argument("--readonly-max-total-bytes", type=int, default=MAX_READONLY_TOTAL_BYTES)
    p_reg.add_argument("--egress-max-response-bytes", type=int, default=MAX_READONLY_FILE_BYTES)
    p_reg.add_argument("--drive-grant-prefix", default=None)
    p_reg.add_argument("--drive-folder-id", default=None)
    p_reg.add_argument("--drive-max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES)
    p_reg.add_argument("--drive-max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES)
    p_reg.add_argument("--memory-bytes", type=int, default=DEFAULT_MEMORY_BYTES)

    p_exec = sub.add_parser("exec", help="run a command inside the workspace's bwrap sandbox")
    p_exec.add_argument("--workspace-id", required=True)
    p_exec.add_argument("--session-id")
    p_exec.add_argument("--run-id")
    p_exec.add_argument("--timeout", type=float, default=None)
    _add_escalation_guard_flags(p_exec)
    p_exec.add_argument("command", nargs=argparse.REMAINDER)

    p_rec = sub.add_parser("recover", help="reconcile dead execution or delivery after crash/SIGKILL")
    p_rec.add_argument("--workspace-id", required=True)

    p_res = sub.add_parser("resume", help="resume retained workspace strictly under original immutable grant")
    p_res.add_argument("--workspace-id", required=True)
    p_res.add_argument("--session-id")
    p_res.add_argument("--run-id")
    p_res.add_argument("--timeout", type=float, default=None)
    _add_escalation_guard_flags(p_res)
    p_res.add_argument("command", nargs=argparse.REMAINDER)

    p_dlv = sub.add_parser("deliver", help="host-side controlled Drive delivery bridge")
    p_dlv.add_argument("--workspace-id", required=True)
    p_dlv.add_argument("--source", required=True)
    p_dlv.add_argument("--destination", required=True)
    p_dlv.add_argument("--dry-run", action="store_true")

    p_ret = sub.add_parser("retain", help="explicitly mark workspace retained")
    p_ret.add_argument("--workspace-id", required=True)
    p_ret.add_argument("--note", default="")

    p_arc = sub.add_parser("archive", help="freeze and archive workspace")
    p_arc.add_argument("--workspace-id", required=True)

    p_ins = sub.add_parser("inspect", help="inspect workspace manifest, HMAC authority, and audit chain")
    p_ins.add_argument("--workspace-id", required=True)

    p_lch = sub.add_parser(
        "launch",
        help="launch a session-scoped client (claude, codex, grok, agy) inside the workspace with 0400 --settings",
    )
    p_lch.add_argument("--workspace-id", required=True)
    p_lch.add_argument("--client", default="claude")
    p_lch.add_argument("--session-id", default=None)
    p_lch.add_argument("client_args", nargs=argparse.REMAINDER)

    p_gh = sub.add_parser("guard-hook", help="authoritative PreToolUse guard for Research Workspace & CRS sessions")
    p_gh.add_argument(
        "--client",
        default=None,
        choices=("agy", "claude", "codex", "grok"),
        help="client hook JSON protocol (auto-detected from payload/session when omitted)",
    )
    p_gh.add_argument(
        "--protocol-check",
        action="store_true",
        help="emit guard hook protocol/version identity JSON and exit without reading stdin",
    )

    p_sexec = sub.add_parser("_session-exec", help="internal lineage-verified sandbox runner for guarded AGY sessions")
    p_sexec.add_argument("--session-id", required=True)
    p_sexec.add_argument("--b64-cmd", required=True)
    p_sexec.add_argument("--rel-cwd", default=None)
    p_sexec.add_argument("--timeout", type=float, default=None)

    sub.add_parser(
        "_canonical-exec",
        add_help=False,
        help="internal inner-bwrap read-only compute runner for canonical-readonly v2",
    )

    from agent_toolchain.research_jobs import add_job_and_policy_subparsers

    add_job_and_policy_subparsers(sub)

    return parser


def main(argv: list[str] | None = None, *, _config: StorageConfig | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "_canonical-exec":
        from agent_toolchain.canonical_sandbox import main as _canonical_sandbox_main

        return _canonical_sandbox_main(raw_argv[1:])
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    config = _config if _config is not None else StorageConfig()
    try:
        if args.subcommand in {"job", "policy"}:
            from agent_toolchain.research_jobs import JobStorageConfig, dispatch_job_or_policy_cli

            return dispatch_job_or_policy_cli(args, JobStorageConfig(ws_config=config))

        if args.subcommand == "guard-hook":
            from agent_toolchain.research_guard import (
                GuardConfig,
                guard_protocol_info,
                run_guard_hook,
            )

            if args.protocol_check:
                print(json.dumps(guard_protocol_info(), ensure_ascii=False, sort_keys=True))
                return 0
            return run_guard_hook(config=GuardConfig(storage=config, client_id=args.client))

        if args.subcommand == "launch":
            c_args = list(args.client_args)
            if c_args[:1] == ["--"]:
                c_args = c_args[1:]
            return launch_workspace_client_session(
                config,
                args.workspace_id,
                client_id=args.client,
                session_id=args.session_id,
                client_args=c_args,
            )

        if args.subcommand == "_session-exec":
            rc, _payload = session_exec_command(
                config,
                session_id=args.session_id,
                b64_cmd=args.b64_cmd,
                timeout_seconds=args.timeout,
                rel_cwd=args.rel_cwd,
            )
            return rc

        if args.subcommand == "register":
            payload = register_workspace(
                config=config,
                workspace_id=args.workspace_id,
                name=args.name,
                workspace_root=args.workspace_root,
                client_id=args.client_id,
                readonly_files=args.readonly_file,
                readonly_git_exports=args.readonly_git_export,
                readonly_dirs=args.readonly_dir,
                network_profile=args.network_profile,
                allow_domains=args.allow_domain,
                trusted_tls_ca_paths=args.trusted_tls_ca,
                readonly_max_file_bytes=args.readonly_max_file_bytes,
                readonly_max_total_bytes=args.readonly_max_total_bytes,
                egress_max_response_bytes=args.egress_max_response_bytes,
                drive_grant_prefix=args.drive_grant_prefix,
                drive_folder_id=args.drive_folder_id,
                drive_max_file_bytes=args.drive_max_file_bytes,
                drive_max_total_bytes=args.drive_max_total_bytes,
                memory_bytes=args.memory_bytes,
            )
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
            return 0

        if args.subcommand == "exec":
            command = list(args.command)
            if command[:1] == ["--"]:
                command = command[1:]
            if not command:
                raise WorkspaceError("INVALID_COMMAND", "a command after -- is required")
            sid = args.session_id or f"rws-sess-{secrets.token_hex(6)}"
            rid = args.run_id or f"rws-run-{secrets.token_hex(6)}"
            rc, payload = execute_in_workspace(
                config,
                args.workspace_id,
                command,
                session_id=sid,
                run_id=rid,
                running_state="ACTIVE",
                event_name="exec",
                escalation_args=args,
                timeout_seconds=args.timeout,
            )
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True), file=sys.stderr)
            return rc

        if args.subcommand == "recover":
            payload = recover_workspace(config, args.workspace_id)
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
            return 0

        if args.subcommand == "resume":
            command = list(args.command)
            if command[:1] == ["--"]:
                command = command[1:]
            rc, payload = resume_workspace(
                config,
                args.workspace_id,
                command,
                session_id=args.session_id,
                run_id=args.run_id,
                escalation_args=args,
                timeout_seconds=args.timeout,
            )
            stream = sys.stdout if not command else sys.stderr
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True), file=stream)
            return rc

        if args.subcommand == "deliver":
            payload = deliver_from_workspace(
                config,
                args.workspace_id,
                source=args.source,
                destination=args.destination,
                dry_run=bool(args.dry_run),
            )
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
            return 0

        if args.subcommand == "retain":
            payload = retain_workspace(config, args.workspace_id, note=args.note)
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
            return 0

        if args.subcommand == "archive":
            payload = archive_workspace(config, args.workspace_id)
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
            return 0

        if args.subcommand == "inspect":
            payload = inspect_workspace(config, args.workspace_id)
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
            return 0

        raise WorkspaceError("UNKNOWN_SUBCOMMAND", f"unknown subcommand: {args.subcommand}")
    except WorkspaceError as exc:
        err_payload = {"ok": False, "code": exc.code, "reason": exc.reason}
        print(json.dumps(err_payload, ensure_ascii=False, sort_keys=True), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
