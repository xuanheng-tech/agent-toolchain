"""Zero-dependency sandbox client for the Research Workspace AF_UNIX egress bridge.

This module is mounted read-only inside the `--unshare-net` bubblewrap sandbox at
`/work/runtime/research_egress_client.py` and can be imported directly without host
package dependencies. All fetched payloads are transferred as lossless base64-encoded
bytes with SHA-256 verification and strict rejection of truncated or incomplete reads.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
from typing import Any

DEFAULT_SOCKET_PATH = "/run/research-egress.sock"
DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_POST_BODY_BYTES = 8 * 1024
# Covers a full 50 MiB raw response base64-encoded (~66.67 MiB) plus JSON envelope metadata.
MAX_FRAME_BYTES = 72 * 1024 * 1024


class EgressFetchError(RuntimeError):
    """Raised when the egress bridge refuses or fails to return a complete payload."""

    def __init__(
        self,
        code: str,
        reason: str,
        *,
        status: int = 0,
        response: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason
        self.status = status
        self.response = dict(response) if response is not None else {}


def fetch_response(
    url: str,
    *,
    method: str = "GET",
    socket_path: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int | None = None,
    referer: str | None = None,
    body: bytes | str | None = None,
    content_type: str | None = None,
) -> dict[str, Any]:
    """Send one JSON-line request over the AF_UNIX egress socket and parse the reply."""
    sock_target = socket_path or os.environ.get("RESEARCH_EGRESS_SOCK", DEFAULT_SOCKET_PATH)
    req_payload: dict[str, Any] = {
        "url": url,
        "method": method,
        "timeout": float(timeout),
    }
    if max_bytes is not None:
        req_payload["max_bytes"] = int(max_bytes)
    if referer is not None:
        req_payload["referer"] = referer
    if content_type is not None:
        req_payload["content_type"] = content_type
    if body is not None:
        raw_body = body.encode("utf-8") if isinstance(body, str) else body
        if not isinstance(raw_body, bytes):
            raise EgressFetchError("EGRESS_INVALID_POST_BODY", "body must be bytes or str")
        if len(raw_body) > MAX_POST_BODY_BYTES:
            raise EgressFetchError(
                "EGRESS_REQUEST_BODY_TOO_LARGE",
                f"POST request body exceeds {MAX_POST_BODY_BYTES} bytes (got {len(raw_body)})",
                status=413,
            )
        req_payload["body_b64"] = base64.b64encode(raw_body).decode("ascii")
    req_line = (json.dumps(req_payload, separators=(",", ":")) + "\n").encode("utf-8")

    chunks: list[bytes] = []
    total = 0
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(float(timeout) + 10.0)
        client.connect(sock_target)
        client.sendall(req_line)
        while True:
            data = client.recv(262144)
            if not data:
                break
            total += len(data)
            if total > MAX_FRAME_BYTES:
                raise EgressFetchError(
                    "EGRESS_FRAME_TOO_LARGE",
                    f"egress response frame exceeded {MAX_FRAME_BYTES} bytes",
                )
            nl_idx = data.find(b"\n")
            if nl_idx != -1:
                chunks.append(data[:nl_idx])
                break
            chunks.append(data)

    raw = b"".join(chunks)
    if not raw:
        raise EgressFetchError("EGRESS_EMPTY_REPLY", "egress proxy closed without a response")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EgressFetchError("EGRESS_PROTOCOL_ERROR", f"invalid JSON reply: {exc}") from exc
    if not isinstance(parsed, dict):
        raise EgressFetchError("EGRESS_PROTOCOL_ERROR", "egress reply must be a JSON object")
    return parsed


def fetch_bytes(
    url: str,
    *,
    method: str = "GET",
    socket_path: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int | None = None,
    referer: str | None = None,
    body: bytes | str | None = None,
    content_type: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Fetch exact lossless bytes over the egress bridge and verify SHA-256 completeness."""
    resp = fetch_response(
        url,
        method=method,
        socket_path=socket_path,
        timeout=timeout,
        max_bytes=max_bytes,
        referer=referer,
        body=body,
        content_type=content_type,
    )
    if resp.get("truncated") is True or resp.get("complete") is not True:
        code = str(resp.get("code") or "EGRESS_INCOMPLETE_RESPONSE")
        reason = str(resp.get("reason") or "response was truncated or incomplete")
        raise EgressFetchError(code, reason, status=int(resp.get("status") or 0), response=resp)
    if resp.get("ok") is not True:
        code = str(resp.get("code") or "EGRESS_REQUEST_FAILED")
        reason = str(resp.get("reason") or "egress request refused or failed")
        raise EgressFetchError(code, reason, status=int(resp.get("status") or 0), response=resp)

    body_b64 = resp.get("body_b64")
    expected_len = resp.get("body_bytes_len")
    expected_sha = resp.get("body_sha256")
    if (
        not isinstance(body_b64, str)
        or type(expected_len) is not int
        or not isinstance(expected_sha, str)
    ):
        raise EgressFetchError(
            "EGRESS_PROTOCOL_ERROR",
            "egress reply missing binary integrity fields",
            status=int(resp.get("status") or 0),
            response=resp,
        )
    try:
        raw = base64.b64decode(body_b64.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise EgressFetchError(
            "EGRESS_INTEGRITY_MISMATCH",
            f"invalid base64 payload: {exc}",
            status=int(resp.get("status") or 0),
            response=resp,
        ) from exc

    actual_sha = hashlib.sha256(raw).hexdigest()
    if len(raw) != expected_len or actual_sha != expected_sha:
        raise EgressFetchError(
            "EGRESS_INTEGRITY_MISMATCH",
            f"payload integrity check failed (len={len(raw)} vs {expected_len}, sha={actual_sha} vs {expected_sha})",
            status=int(resp.get("status") or 0),
            response=resp,
        )

    metadata = {k: v for k, v in resp.items() if k != "body_b64"}
    return raw, metadata


def download_file(
    url: str,
    dest: str | Path,
    *,
    method: str = "GET",
    socket_path: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int | None = None,
    referer: str | None = None,
    body: bytes | str | None = None,
    content_type: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Download exact verified bytes into ``dest`` atomically without following symlinks."""
    dest_path = Path(dest)
    if dest_path.is_symlink():
        raise EgressFetchError("EGRESS_UNSAFE_DESTINATION", f"refusing symlink destination: {dest_path}")
    if dest_path.exists() and not overwrite:
        raise EgressFetchError("EGRESS_DESTINATION_EXISTS", f"destination already exists: {dest_path}")

    raw, metadata = fetch_bytes(
        url,
        method=method,
        socket_path=socket_path,
        timeout=timeout,
        max_bytes=max_bytes,
        referer=referer,
        body=body,
        content_type=content_type,
    )
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest_path.parent / f".{dest_path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(raw):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    try:
        if not overwrite and dest_path.exists():
            raise EgressFetchError("EGRESS_DESTINATION_EXISTS", f"destination already exists: {dest_path}")
        os.replace(tmp_path, dest_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return {
        **metadata,
        "path": str(dest_path),
        "bytes": len(raw),
        "sha256": metadata["body_sha256"],
    }


__all__ = [
    "DEFAULT_SOCKET_PATH",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_FRAME_BYTES",
    "MAX_POST_BODY_BYTES",
    "EgressFetchError",
    "download_file",
    "fetch_bytes",
    "fetch_response",
]
