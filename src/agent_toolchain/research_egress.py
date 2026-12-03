"""Controlled network egress bridges for Research Workspace (`research-workspace/v1`).

Provides two strictly separated ephemeral host-side proxies (zero resident daemons):
  1. `EphemeralEgressProxy` (AF_UNIX): single-run public-data HTTPS bridge mounted inside
     the `--unshare-net` bubblewrap sandbox at `/run/research-egress.sock`.
       - Resolves DNS once per hop and refuses all non-public/internal IPs (loopback,
         RFC1918, CGNAT 100.64.0.0/10, link-local, multicast, reserved, unspecified,
         IPv6 ULA fc00::/7, IPv4-mapped/6to4/Teredo/NAT64 IPv6).
       - Connects TCP directly to the verified public IP (`socket.create_connection`) with
         TLS SNI + certificate & hostname verification (`server_hostname=hostname`), never
         re-resolving DNS and never inheriting ambient HTTP(S)_PROXY/ALL_PROXY variables.
       - Manually follows at most 3 redirects, re-validating every hop from scratch.
       - Transfers exact lossless binary payloads via base64 + SHA-256 and fails closed
         on oversized or incomplete responses (`complete=False, truncated=True`).
  2. A per-session HTTP CONNECT proxy forwards requests for the client's model hosts
     on port 443 to the host proxy at `127.0.0.1:7894`. AGY connects over loopback.
     The Codex listener uses a Unix socket for mounting into its network namespace.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import ssl
import struct
import tempfile
import threading
from typing import Any
import urllib.parse

MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 50 * 1024 * 1024
HARD_MAX_RESPONSE_BYTES = 128 * 1024 * 1024
MAX_POST_BODY_BYTES = 8 * 1024
MAX_REFERER_BYTES = 2048
MAX_REDIRECTS = 3
DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_TIMEOUT_SECONDS = 60.0
ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST"})
ALLOWED_POST_CONTENT_TYPES = frozenset(
    {
        "application/x-www-form-urlencoded",
        "application/json",
    }
)
ALLOWED_UDS_REQUEST_KEYS = frozenset(
    {
        "url",
        "method",
        "timeout",
        "max_bytes",
        "referer",
        "content_type",
        "body_b64",
        "stream",
    }
)
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

# Hardcoded outer-session AGY model API host allowlist (zero overlap with public-data egress).
AGY_MODEL_API_HOSTS = frozenset(
    {
        "daily-cloudcode-pa.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "oauth2.googleapis.com",
        "www.googleapis.com",
        "play.googleapis.com",
        "generativelanguage.googleapis.com",
        "lh3.googleusercontent.com",
    }
)
PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
             "http_proxy", "https_proxy", "all_proxy", "no_proxy")
CODEX_MODEL_API_HOSTS = frozenset({"chatgpt.com", "auth.openai.com"})
DEFAULT_UPSTREAM_MODEL_PROXY: tuple[str, int] = ("127.0.0.1", 7894)
MAX_CONNECT_HEADER_BYTES = 16 * 1024

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_ULA_NET = ipaddress.ip_network("fc00::/7")
_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")


class EgressPolicyError(Exception):
    """Raised when an outbound request violates egress policy."""

    def __init__(self, code: str, reason: str, status: int = 403) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.status = status


def _is_forbidden_ip(ip_str: str) -> tuple[bool, str]:
    """Return (True, reason) if ``ip_str`` is non-public, internal, or invalid."""
    if not isinstance(ip_str, str) or "%" in ip_str:
        return True, f"invalid or scoped IP address: {ip_str!r}"
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, f"invalid IP address: {ip_str}"

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_forbidden_ip(str(ip.ipv4_mapped))
        if ip.sixtofour is not None:
            forbidden, detail = _is_forbidden_ip(str(ip.sixtofour))
            if forbidden:
                return True, f"6to4 embedded IP blocked: {detail}"
        if ip.teredo is not None:
            for embedded in ip.teredo:
                forbidden, detail = _is_forbidden_ip(str(embedded))
                if forbidden:
                    return True, f"Teredo embedded IP blocked: {detail}"
        if ip in _NAT64_WELL_KNOWN_NET or ip in _NAT64_LOCAL_NET:
            return True, f"NAT64 IPv6 address blocked: {ip}"
        if ip in _ULA_NET:
            return True, f"IPv6 ULA fc00::/7 IP blocked: {ip}"

    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True, f"CGNAT 100.64.0.0/10 IP blocked: {ip}"
    if ip.is_loopback:
        return True, f"loopback IP blocked: {ip}"
    if ip.is_private:
        return True, f"private/RFC1918 IP blocked: {ip}"
    if ip.is_link_local:
        return True, f"link-local IP blocked: {ip}"
    if ip.is_multicast:
        return True, f"multicast IP blocked: {ip}"
    if ip.is_reserved:
        return True, f"reserved IP blocked: {ip}"
    if ip.is_unspecified:
        return True, f"unspecified IP blocked: {ip}"
    if not ip.is_global:
        return True, f"non-global IP blocked: {ip}"
    return False, ""


def _domain_allowed(hostname: str, allowed_domains: tuple[str, ...]) -> bool:
    host = hostname.rstrip(".").lower()
    if not host:
        return False
    for pattern in allowed_domains:
        pat = pattern.strip().rstrip(".").lower()
        if not pat or pat == "*" or "*" in pat:
            continue
        if pat.startswith("."):
            if host.endswith(pat) and len(host) > len(pat):
                return True
        elif host == pat:
            return True
    return False


def validate_egress_url(
    url: str,
    *,
    allowed_domains: tuple[str, ...],
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> tuple[urllib.parse.ParseResult, list[str]]:
    """Validate URL scheme, port, hostname allowlist, and resolved public IP addresses."""
    if not isinstance(url, str) or not url.strip() or len(url) > 4096:
        raise EgressPolicyError("EGRESS_INVALID_URL", "URL must be a bounded non-empty string", 400)
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise EgressPolicyError("EGRESS_INVALID_URL", "URL contains control characters", 400)

    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError as exc:
        raise EgressPolicyError("EGRESS_INVALID_URL", f"invalid URL syntax: {exc}", 400) from exc

    if parsed.scheme.lower() != "https":
        raise EgressPolicyError(
            "EGRESS_SCHEME_BLOCKED",
            f"only https:// is permitted for public-data egress (got {parsed.scheme!r})",
            403,
        )
    if parsed.username or parsed.password:
        raise EgressPolicyError("EGRESS_CREDENTIALS_BLOCKED", "URL userinfo is forbidden", 403)

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise EgressPolicyError("EGRESS_INVALID_URL", "URL missing hostname", 400)

    stripped_host = hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped_host)
    except ValueError:
        pass
    else:
        forbidden, detail = _is_forbidden_ip(stripped_host)
        code = "EGRESS_PRIVATE_IP_BLOCKED" if forbidden else "EGRESS_IP_LITERAL_BLOCKED"
        raise EgressPolicyError(code, detail or f"raw IP literal blocked: {hostname}", 403)

    if (
        hostname in {"localhost", "localhost.localdomain"}
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
        or hostname.endswith(".localhost")
    ):
        raise EgressPolicyError(
            "EGRESS_INTERNAL_HOST_BLOCKED",
            f"internal hostname blocked: {hostname}",
            403,
        )

    if not _domain_allowed(hostname, allowed_domains):
        raise EgressPolicyError(
            "EGRESS_DOMAIN_NOT_ALLOWED",
            f"hostname {hostname!r} is not in allowed_domains",
            403,
        )

    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise EgressPolicyError("EGRESS_PORT_BLOCKED", f"invalid port: {exc}", 403) from exc
    if port != 443:
        raise EgressPolicyError(
            "EGRESS_PORT_BLOCKED",
            f"only port 443 is permitted (got {port})",
            403,
        )

    try:
        infos = resolver(hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise EgressPolicyError(
            "EGRESS_DNS_FAILED",
            f"DNS resolution failed for {hostname}: {exc}",
            502,
        ) from exc

    resolved_ips = sorted({str(info[4][0]) for info in infos if info and info[4]})
    if not resolved_ips:
        raise EgressPolicyError(
            "EGRESS_DNS_EMPTY",
            f"no IP addresses resolved for {hostname}",
            502,
        )

    for ip_str in resolved_ips:
        forbidden, detail = _is_forbidden_ip(ip_str)
        if forbidden:
            raise EgressPolicyError(
                "EGRESS_PRIVATE_IP_BLOCKED",
                f"hostname {hostname!r} resolved to forbidden address: {detail}",
                403,
            )

    return parsed, resolved_ips


def validate_egress_referer(
    referer: str,
    *,
    allowed_domains: tuple[str, ...],
) -> str:
    """Validate an optional Referer header: https-only, zero CRLF/control chars, allowlisted host."""
    if not isinstance(referer, str) or not referer.strip() or len(referer) > MAX_REFERER_BYTES:
        raise EgressPolicyError(
            "EGRESS_REFERER_INVALID",
            f"Referer must be a non-empty string <= {MAX_REFERER_BYTES} chars",
            400,
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in referer):
        raise EgressPolicyError(
            "EGRESS_REFERER_INVALID",
            "Referer contains forbidden control or newline characters",
            400,
        )
    cleaned = referer.strip()
    try:
        parsed = urllib.parse.urlparse(cleaned)
    except ValueError as exc:
        raise EgressPolicyError("EGRESS_REFERER_INVALID", f"invalid Referer URL: {exc}", 400) from exc

    if parsed.scheme.lower() != "https":
        raise EgressPolicyError(
            "EGRESS_REFERER_INVALID",
            f"Referer must use https:// scheme (got {parsed.scheme!r})",
            403,
        )
    if parsed.username or parsed.password:
        raise EgressPolicyError("EGRESS_REFERER_INVALID", "Referer userinfo is forbidden", 403)
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise EgressPolicyError("EGRESS_REFERER_INVALID", "Referer missing hostname", 400)

    stripped_host = hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped_host)
    except ValueError:
        pass
    else:
        raise EgressPolicyError("EGRESS_REFERER_NOT_ALLOWED", f"raw IP Referer blocked: {hostname}", 403)

    if (
        hostname in {"localhost", "localhost.localdomain"}
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
        or hostname.endswith(".localhost")
    ):
        raise EgressPolicyError("EGRESS_REFERER_NOT_ALLOWED", f"internal Referer blocked: {hostname}", 403)

    if not _domain_allowed(hostname, allowed_domains):
        raise EgressPolicyError(
            "EGRESS_REFERER_NOT_ALLOWED",
            f"Referer host {hostname!r} is not in allowed_domains",
            403,
        )
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise EgressPolicyError("EGRESS_REFERER_INVALID", f"invalid Referer port: {exc}", 403) from exc
    if port != 443:
        raise EgressPolicyError("EGRESS_REFERER_INVALID", f"Referer port must be 443 (got {port})", 403)
    return cleaned


def _validate_post_content_type(content_type: str | None) -> tuple[str, str]:
    """Validate controlled POST Content-Type strictly against allowed query media types."""
    if not isinstance(content_type, str) or not content_type.strip() or len(content_type) > 128:
        raise EgressPolicyError(
            "EGRESS_CONTENT_TYPE_FORBIDDEN",
            "POST requires Content-Type in {application/x-www-form-urlencoded, application/json}",
            403,
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in content_type):
        raise EgressPolicyError(
            "EGRESS_CONTENT_TYPE_FORBIDDEN",
            "Content-Type contains forbidden control characters",
            400,
        )
    parts = [part.strip() for part in content_type.split(";")]
    media_type = parts[0].lower()
    if media_type not in ALLOWED_POST_CONTENT_TYPES:
        raise EgressPolicyError(
            "EGRESS_CONTENT_TYPE_FORBIDDEN",
            f"POST Content-Type {media_type!r} is not permitted",
            403,
        )
    params = [p for p in parts[1:] if p]
    if len(params) > 1:
        raise EgressPolicyError(
            "EGRESS_CONTENT_TYPE_FORBIDDEN",
            "POST Content-Type allows at most an optional charset=utf-8 parameter",
            403,
        )
    if params:
        k, sep, v = params[0].partition("=")
        if not sep or k.strip().lower() != "charset" or v.strip().strip('"').lower() != "utf-8":
            raise EgressPolicyError(
                "EGRESS_CONTENT_TYPE_FORBIDDEN",
                f"unsupported Content-Type parameter: {params[0]!r}",
                403,
            )
        return media_type, f"{media_type}; charset=utf-8"
    return media_type, media_type


def _validate_post_body(body: bytes | None, media_type: str) -> bytes:
    if body is None:
        raw = b""
    elif isinstance(body, bytes):
        raw = body
    else:
        raise EgressPolicyError("EGRESS_INVALID_POST_BODY", "POST body must be bytes", 400)
    if len(raw) > MAX_POST_BODY_BYTES:
        raise EgressPolicyError(
            "EGRESS_REQUEST_BODY_TOO_LARGE",
            f"POST request body exceeds {MAX_POST_BODY_BYTES} bytes (got {len(raw)})",
            413,
        )
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EgressPolicyError("EGRESS_INVALID_POST_BODY", f"POST body must be valid UTF-8: {exc}", 400) from exc
    if "\x00" in decoded:
        raise EgressPolicyError("EGRESS_INVALID_POST_BODY", "POST body must not contain NUL bytes", 400)
    if media_type == "application/json":
        if not decoded.strip():
            raise EgressPolicyError("EGRESS_INVALID_POST_BODY", "application/json POST body must be non-empty JSON", 400)
        try:
            json.loads(decoded)
        except json.JSONDecodeError as exc:
            raise EgressPolicyError("EGRESS_INVALID_POST_BODY", f"invalid JSON POST body: {exc}", 400) from exc
    elif media_type == "application/x-www-form-urlencoded" and ("\r" in decoded or "\n" in decoded):
        raise EgressPolicyError("EGRESS_INVALID_POST_BODY", "form POST body must not contain CR/LF", 400)
    return raw


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects directly to a pre-validated IP with SNI & cert verification."""

    def __init__(
        self,
        hostname: str,
        *,
        pinned_ip: str,
        port: int = 443,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        context: ssl.SSLContext,
        connector: Callable[[tuple[str, int], float], socket.socket] = socket.create_connection,
    ) -> None:
        super().__init__(hostname, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._connector = connector

    def connect(self) -> None:
        raw_sock = self._connector((self._pinned_ip, self.port), self.timeout)
        try:
            raw_sock.settimeout(self.timeout)
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


def _default_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class _ClientDisconnectError(Exception):
    """Internal signal that the local UDS streaming client disconnected early."""


def _request_target(parsed: urllib.parse.ParseResult) -> str:
    path = parsed.path or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _parse_content_length_headers(
    header_values: list[str],
    *,
    chunked: bool,
    has_transfer_encoding: bool = False,
) -> int | None:
    if (chunked or has_transfer_encoding) and header_values:
        raise EgressPolicyError(
            "EGRESS_INVALID_CONTENT_LENGTH",
            "ambiguous response carries both Transfer-Encoding and Content-Length",
            502,
        )
    if not header_values:
        return None
    parsed: list[int] = []
    for raw_header in header_values:
        for token in raw_header.split(","):
            cleaned = token.strip()
            if not cleaned or not cleaned.isdigit():
                raise EgressPolicyError(
                    "EGRESS_INVALID_CONTENT_LENGTH",
                    f"invalid Content-Length header: {raw_header!r}",
                    502,
                )
            parsed.append(int(cleaned))
    if not parsed:
        return None
    if len(set(parsed)) != 1:
        raise EgressPolicyError(
            "EGRESS_INVALID_CONTENT_LENGTH",
            f"conflicting multiple Content-Length headers: {header_values!r}",
            502,
        )
    return parsed[0]


def _open_pinned_connection(
    hostname: str,
    resolved_ips: list[str],
    *,
    timeout: float,
    context: ssl.SSLContext,
    connector: Callable[[tuple[str, int], float], socket.socket],
) -> tuple[_PinnedHTTPSConnection, str]:
    last_exc: Exception | None = None
    for ip_str in resolved_ips:
        conn = _PinnedHTTPSConnection(
            hostname,
            pinned_ip=ip_str,
            port=443,
            timeout=timeout,
            context=context,
            connector=connector,
        )
        try:
            conn.connect()
            return conn, ip_str
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            conn.close()
            last_exc = exc
            # Do not retry other IPs on TLS certificate/hostname verification failure.
            if isinstance(exc, ssl.SSLCertVerificationError):
                raise EgressPolicyError(
                    "EGRESS_TLS_VERIFICATION_FAILED",
                    f"TLS verification failed for {hostname}: {exc}",
                    502,
                ) from exc
    raise EgressPolicyError(
        "EGRESS_UPSTREAM_ERROR",
        f"upstream connection failed for {hostname}: {last_exc}",
        502,
    ) from last_exc


def perform_controlled_fetch(
    url: str,
    *,
    method: str = "GET",
    allowed_domains: tuple[str, ...],
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    referer: str | None = None,
    body: bytes | None = None,
    content_type: str | None = None,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
    connector: Callable[[tuple[str, int], float], socket.socket] = socket.create_connection,
    ssl_context: ssl.SSLContext | None = None,
    chunk_callback: Callable[[bytes], None] | None = None,
) -> dict[str, Any]:
    """Execute one DNS-pinned, proxy-free HTTPS GET/HEAD/POST fetch with binary integrity."""
    norm_method = method.upper()
    if norm_method not in ALLOWED_METHODS:
        raise EgressPolicyError(
            "EGRESS_METHOD_BLOCKED",
            f"only GET/HEAD/POST are permitted (got {norm_method!r})",
            403,
        )
    if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
        raise EgressPolicyError(
            "EGRESS_INVALID_TIMEOUT",
            f"timeout must be in (0, {MAX_TIMEOUT_SECONDS}]",
            400,
        )
    if max_bytes < 1 or max_bytes > HARD_MAX_RESPONSE_BYTES:
        raise EgressPolicyError(
            "EGRESS_INVALID_MAX_BYTES",
            f"max_bytes must be in [1, {HARD_MAX_RESPONSE_BYTES}]",
            400,
        )

    valid_referer: str | None = None
    if referer is not None:
        valid_referer = validate_egress_referer(referer, allowed_domains=allowed_domains)

    post_body: bytes | None = None
    post_ct_header: str | None = None
    if norm_method == "POST":
        media_type, post_ct_header = _validate_post_content_type(content_type)
        post_body = _validate_post_body(body, media_type)
    else:
        if body is not None or content_type is not None:
            raise EgressPolicyError(
                "EGRESS_BODY_FORBIDDEN",
                f"{norm_method} requests must not carry body or content_type",
                400,
            )

    context = ssl_context if ssl_context is not None else _default_ssl_context()
    current_url = url

    for hop in range(MAX_REDIRECTS + 1):
        parsed, resolved_ips = validate_egress_url(
            current_url,
            allowed_domains=allowed_domains,
            resolver=resolver,
        )
        hostname = (parsed.hostname or "").strip().lower()
        target = _request_target(parsed)
        conn, connected_ip = _open_pinned_connection(
            hostname,
            resolved_ips,
            timeout=timeout,
            context=context,
            connector=connector,
        )
        try:
            headers = {
                "Host": hostname,
                "User-Agent": "research-workspace-egress-bridge/1.2",
                "Accept-Encoding": "identity",
                "Connection": "close",
            }
            if valid_referer is not None:
                headers["Referer"] = valid_referer
            if norm_method == "POST":
                assert post_ct_header is not None and post_body is not None
                headers["Content-Type"] = post_ct_header
                headers["Content-Length"] = str(len(post_body))
                conn.request("POST", target, body=post_body, headers=headers)
            else:
                conn.request(norm_method, target, headers=headers)
            resp = conn.getresponse()
            status = int(resp.status)
            resp_content_type = resp.getheader("Content-Type") or ""

            if status in REDIRECT_STATUSES:
                if norm_method == "POST":
                    raise EgressPolicyError(
                        "EGRESS_POST_REDIRECT_FORBIDDEN",
                        f"redirects are forbidden for controlled POST queries (status={status})",
                        403,
                    )
                if hop >= MAX_REDIRECTS:
                    raise EgressPolicyError(
                        "EGRESS_TOO_MANY_REDIRECTS",
                        "exceeded redirect hop limit",
                        502,
                    )
                location = resp.getheader("Location")
                if not location:
                    raise EgressPolicyError(
                        "EGRESS_REDIRECT_INVALID",
                        "redirect missing Location header",
                        502,
                    )
                current_url = urllib.parse.urljoin(current_url, location)
                continue

            cl_headers = resp.headers.get_all("Content-Length") or []
            te_headers = resp.headers.get_all("Transfer-Encoding") or []
            declared_len = _parse_content_length_headers(
                cl_headers,
                chunked=bool(resp.chunked),
                has_transfer_encoding=bool(te_headers),
            )
            if norm_method != "HEAD" and declared_len is not None and declared_len > max_bytes:
                return {
                    "ok": False,
                    "status": status,
                    "code": "EGRESS_RESPONSE_TOO_LARGE",
                    "reason": f"declared Content-Length {declared_len} exceeds max_bytes {max_bytes}",
                    "final_url": current_url,
                    "resolved_ips": resolved_ips,
                    "connected_ip": connected_ip,
                    "content_type": resp_content_type,
                    "declared_content_length": declared_len,
                    "body_bytes_len": 0,
                    "complete": False,
                    "truncated": True,
                }

            if norm_method == "HEAD":
                resp_body: bytes | None = b""
                body_bytes_len = 0
                body_sha = hashlib.sha256(b"").hexdigest()
            elif chunk_callback is not None:
                hasher = hashlib.sha256()
                body_bytes_len = 0
                emit_chunks = status < 400
                try:
                    while True:
                        remaining = (max_bytes + 1) - body_bytes_len
                        chunk = resp.read(min(65536, remaining))
                        if not chunk:
                            break
                        if body_bytes_len + len(chunk) > max_bytes:
                            return {
                                "ok": False,
                                "status": status,
                                "code": "EGRESS_RESPONSE_TOO_LARGE",
                                "reason": f"response exceeded max_bytes limit ({max_bytes})",
                                "final_url": current_url,
                                "resolved_ips": resolved_ips,
                                "connected_ip": connected_ip,
                                "content_type": resp_content_type,
                                "declared_content_length": declared_len,
                                "body_bytes_len": max_bytes,
                                "complete": False,
                                "truncated": True,
                            }
                        hasher.update(chunk)
                        body_bytes_len += len(chunk)
                        if emit_chunks:
                            chunk_callback(chunk)
                except http.client.IncompleteRead as exc:
                    return {
                        "ok": False,
                        "status": status,
                        "code": "EGRESS_INCOMPLETE_RESPONSE",
                        "reason": f"upstream closed before full response: {exc}",
                        "final_url": current_url,
                        "resolved_ips": resolved_ips,
                        "connected_ip": connected_ip,
                        "content_type": resp_content_type,
                        "declared_content_length": declared_len,
                        "body_bytes_len": body_bytes_len + len(exc.partial),
                        "complete": False,
                        "truncated": True,
                    }
                if declared_len is not None and body_bytes_len != declared_len:
                    return {
                        "ok": False,
                        "status": status,
                        "code": "EGRESS_INCOMPLETE_RESPONSE",
                        "reason": f"upstream closed early ({body_bytes_len} of {declared_len} bytes)",
                        "final_url": current_url,
                        "resolved_ips": resolved_ips,
                        "connected_ip": connected_ip,
                        "content_type": resp_content_type,
                        "declared_content_length": declared_len,
                        "body_bytes_len": body_bytes_len,
                        "complete": False,
                        "truncated": True,
                    }
                if resp.chunked and not resp.isclosed():
                    return {
                        "ok": False,
                        "status": status,
                        "code": "EGRESS_INCOMPLETE_RESPONSE",
                        "reason": "chunked response ended before final terminator",
                        "final_url": current_url,
                        "resolved_ips": resolved_ips,
                        "connected_ip": connected_ip,
                        "content_type": resp_content_type,
                        "declared_content_length": declared_len,
                        "body_bytes_len": body_bytes_len,
                        "complete": False,
                        "truncated": True,
                    }
                resp_body = None
                body_sha = hasher.hexdigest()
            else:
                buf = bytearray()
                try:
                    while True:
                        remaining = (max_bytes + 1) - len(buf)
                        chunk = resp.read(min(65536, remaining))
                        if not chunk:
                            break
                        buf.extend(chunk)
                        if len(buf) > max_bytes:
                            return {
                                "ok": False,
                                "status": status,
                                "code": "EGRESS_RESPONSE_TOO_LARGE",
                                "reason": f"response exceeded max_bytes limit ({max_bytes})",
                                "final_url": current_url,
                                "resolved_ips": resolved_ips,
                                "connected_ip": connected_ip,
                                "content_type": resp_content_type,
                                "declared_content_length": declared_len,
                                "body_bytes_len": max_bytes,
                                "complete": False,
                                "truncated": True,
                            }
                except http.client.IncompleteRead as exc:
                    return {
                        "ok": False,
                        "status": status,
                        "code": "EGRESS_INCOMPLETE_RESPONSE",
                        "reason": f"upstream closed before full response: {exc}",
                        "final_url": current_url,
                        "resolved_ips": resolved_ips,
                        "connected_ip": connected_ip,
                        "content_type": resp_content_type,
                        "declared_content_length": declared_len,
                        "body_bytes_len": len(exc.partial),
                        "complete": False,
                        "truncated": True,
                    }

                resp_body = bytes(buf)
                body_bytes_len = len(resp_body)
                if declared_len is not None and body_bytes_len != declared_len:
                    return {
                        "ok": False,
                        "status": status,
                        "code": "EGRESS_INCOMPLETE_RESPONSE",
                        "reason": f"upstream closed early ({body_bytes_len} of {declared_len} bytes)",
                        "final_url": current_url,
                        "resolved_ips": resolved_ips,
                        "connected_ip": connected_ip,
                        "content_type": resp_content_type,
                        "declared_content_length": declared_len,
                        "body_bytes_len": body_bytes_len,
                        "complete": False,
                        "truncated": True,
                    }
                if resp.chunked and not resp.isclosed():
                    return {
                        "ok": False,
                        "status": status,
                        "code": "EGRESS_INCOMPLETE_RESPONSE",
                        "reason": "chunked response ended before final terminator",
                        "final_url": current_url,
                        "resolved_ips": resolved_ips,
                        "connected_ip": connected_ip,
                        "content_type": resp_content_type,
                        "declared_content_length": declared_len,
                        "body_bytes_len": body_bytes_len,
                        "complete": False,
                        "truncated": True,
                    }
                body_sha = hashlib.sha256(resp_body).hexdigest()

            if status >= 400:
                return {
                    "ok": False,
                    "status": status,
                    "code": "EGRESS_UPSTREAM_HTTP_ERROR",
                    "reason": str(resp.reason or ""),
                    "final_url": current_url,
                    "resolved_ips": resolved_ips,
                    "connected_ip": connected_ip,
                    "content_type": resp_content_type,
                    "declared_content_length": declared_len,
                    "body_bytes_len": body_bytes_len,
                    "body_sha256": body_sha,
                    "complete": True,
                    "truncated": False,
                }

            result: dict[str, Any] = {
                "ok": True,
                "status": status,
                "final_url": current_url,
                "resolved_ips": resolved_ips,
                "connected_ip": connected_ip,
                "content_type": resp_content_type,
                "declared_content_length": declared_len,
                "body_bytes_len": body_bytes_len,
                "body_sha256": body_sha,
                "complete": True,
                "truncated": False,
            }
            if resp_body is not None:
                result["body_b64"] = base64.b64encode(resp_body).decode("ascii")
            else:
                result["streamed"] = True
            return result
        except (EgressPolicyError, _ClientDisconnectError):
            raise
        except TimeoutError as exc:
            raise EgressPolicyError("EGRESS_TIMEOUT", f"upstream timed out: {exc}", 504) from exc
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise EgressPolicyError("EGRESS_UPSTREAM_ERROR", f"upstream request failed: {exc}", 502) from exc
        finally:
            conn.close()

    raise EgressPolicyError("EGRESS_TOO_MANY_REDIRECTS", "exceeded redirect hop limit", 502)


class _UnixEgressServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        socket_path: str,
        *,
        allowed_domains: tuple[str, ...],
        max_bytes: int = MAX_RESPONSE_BYTES,
        audit_callback: Callable[[dict[str, Any]], None] | None = None,
        resolver: Callable[..., list[Any]] = socket.getaddrinfo,
        connector: Callable[[tuple[str, int], float], socket.socket] = socket.create_connection,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.allowed_domains = allowed_domains
        self.max_bytes = max_bytes
        self.audit_callback = audit_callback
        self.resolver = resolver
        self.connector = connector
        self.ssl_context = ssl_context
        super().__init__(socket_path, _UnixEgressHandler)


class _UnixEgressHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        server: _UnixEgressServer = self.server  # type: ignore[assignment]
        raw = self.rfile.readline(MAX_REQUEST_BYTES + 1)
        if not raw or len(raw) > MAX_REQUEST_BYTES:
            self._reply(
                {
                    "ok": False,
                    "status": 400,
                    "code": "EGRESS_INVALID_REQUEST",
                    "reason": "request missing or too large",
                    "complete": False,
                    "truncated": False,
                }
            )
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JSON object required")
        except (UnicodeDecodeError, ValueError) as exc:
            self._reply(
                {
                    "ok": False,
                    "status": 400,
                    "code": "EGRESS_INVALID_REQUEST",
                    "reason": str(exc),
                    "complete": False,
                    "truncated": False,
                }
            )
            return

        req_stream_raw = payload.get("stream", False)
        req_stream = req_stream_raw is True
        unknown_keys = sorted(set(payload.keys()) - ALLOWED_UDS_REQUEST_KEYS)
        if unknown_keys:
            is_header_attempt = any(
                k.lower() in {"headers", "header", "authorization", "cookie", "cookies"}
                or "auth" in k.lower()
                or "cookie" in k.lower()
                for k in unknown_keys
            )
            code = "EGRESS_CUSTOM_HEADERS_FORBIDDEN" if is_header_attempt else "EGRESS_INVALID_REQUEST"
            status_code = 403 if is_header_attempt else 400
            self._reply(
                {
                    "ok": False,
                    "status": status_code,
                    "code": code,
                    "reason": f"unsupported or forbidden request fields: {', '.join(unknown_keys)}",
                    "complete": False,
                    "truncated": False,
                },
                stream_frame=req_stream,
            )
            return

        url = payload.get("url", "")
        method = str(payload.get("method", "GET"))
        referer = payload.get("referer")
        req_content_type = payload.get("content_type")
        req_body_b64 = payload.get("body_b64")
        if not isinstance(req_stream_raw, bool):
            self._reply(
                {
                    "ok": False,
                    "status": 400,
                    "code": "EGRESS_INVALID_REQUEST",
                    "reason": "stream must be a boolean",
                    "complete": False,
                    "truncated": False,
                }
            )
            return
        req_body_bytes: bytes | None = None
        try:
            req_timeout = float(payload.get("timeout", DEFAULT_TIMEOUT_SECONDS))
            timeout = min(max(req_timeout, 0.1), MAX_TIMEOUT_SECONDS)
            req_max = payload.get("max_bytes")
            max_bytes = server.max_bytes if req_max is None else min(int(req_max), server.max_bytes)
            if req_body_b64 is not None:
                if not isinstance(req_body_b64, str):
                    raise ValueError("body_b64 must be a base64 string")
                if len(req_body_b64) > ((MAX_POST_BODY_BYTES + 3) * 4 // 3) + 16:
                    self._reply(
                        {
                            "ok": False,
                            "status": 413,
                            "code": "EGRESS_REQUEST_BODY_TOO_LARGE",
                            "reason": f"POST request body exceeds {MAX_POST_BODY_BYTES} bytes",
                            "complete": False,
                            "truncated": False,
                        },
                        stream_frame=req_stream,
                    )
                    return
                req_body_bytes = base64.b64decode(req_body_b64.encode("ascii"), validate=True)
        except (TypeError, ValueError) as exc:
            self._reply(
                {
                    "ok": False,
                    "status": 400,
                    "code": "EGRESS_INVALID_REQUEST",
                    "reason": f"invalid request field: {exc}",
                    "complete": False,
                    "truncated": False,
                },
                stream_frame=req_stream,
            )
            return

        audit_entry: dict[str, Any] = {
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "event": "egress_request",
            "method": method.upper(),
            "url": url,
            "has_referer": referer is not None,
            "request_body_bytes": len(req_body_bytes) if req_body_bytes is not None else 0,
            "stream": req_stream,
        }
        try:
            chunk_cb: Callable[[bytes], None] | None = None
            if req_stream:
                def _write_chunk(chunk: bytes) -> None:
                    try:
                        self.wfile.write(struct.pack("!I", len(chunk)))
                        self.wfile.write(chunk)
                        self.wfile.flush()
                    except OSError as exc:
                        raise _ClientDisconnectError(str(exc)) from exc

                chunk_cb = _write_chunk

            response = perform_controlled_fetch(
                url,
                method=method,
                allowed_domains=server.allowed_domains,
                timeout=timeout,
                max_bytes=max_bytes,
                referer=referer,
                body=req_body_bytes,
                content_type=req_content_type,
                resolver=server.resolver,
                connector=server.connector,
                ssl_context=server.ssl_context,
                chunk_callback=chunk_cb,
            )
            audit_entry.update(
                allowed=True,
                ok=bool(response.get("ok")),
                status=response.get("status"),
                code=response.get("code"),
                resolved_ips=response.get("resolved_ips", []),
                connected_ip=response.get("connected_ip"),
                body_bytes_len=response.get("body_bytes_len", 0),
                body_sha256=response.get("body_sha256"),
                complete=response.get("complete"),
                truncated=response.get("truncated"),
            )
            self._reply(response, stream_frame=req_stream)
        except _ClientDisconnectError as exc:
            audit_entry.update(allowed=True, ok=False, status=499, code="EGRESS_CLIENT_DISCONNECTED", reason=str(exc))
        except EgressPolicyError as exc:
            audit_entry.update(allowed=False, status=exc.status, code=exc.code, reason=exc.reason)
            self._reply(
                {
                    "ok": False,
                    "status": exc.status,
                    "code": exc.code,
                    "reason": exc.reason,
                    "complete": False,
                    "truncated": False,
                },
                stream_frame=req_stream,
            )
        finally:
            if server.audit_callback is not None:
                with suppress(Exception):
                    server.audit_callback(audit_entry)

    def _reply(self, body: dict[str, Any], *, stream_frame: bool = False) -> None:
        with suppress(OSError):
            if stream_frame:
                self.wfile.write(struct.pack("!I", 0))
            encoded = (json.dumps(body, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            self.wfile.write(encoded)
            self.wfile.flush()


class EphemeralEgressProxy:
    """Context manager owning one ephemeral AF_UNIX public-data egress proxy for a single run."""

    def __init__(
        self,
        socket_path: Path,
        *,
        allowed_domains: tuple[str, ...],
        max_bytes: int = MAX_RESPONSE_BYTES,
        audit_callback: Callable[[dict[str, Any]], None] | None = None,
        resolver: Callable[..., list[Any]] = socket.getaddrinfo,
        connector: Callable[[tuple[str, int], float], socket.socket] = socket.create_connection,
        ssl_context: ssl.SSLContext | None = None,
        trusted_ca_files: tuple[Path, ...] = (),
        trusted_ca_pems: tuple[str, ...] = (),
    ) -> None:
        self.socket_path = socket_path
        self.allowed_domains = allowed_domains
        self.max_bytes = min(max(1, int(max_bytes)), HARD_MAX_RESPONSE_BYTES)
        self.audit_callback = audit_callback
        self.resolver = resolver
        self.connector = connector
        if ssl_context is not None:
            self.ssl_context: ssl.SSLContext | None = ssl_context
        elif trusted_ca_pems or trusted_ca_files:
            ctx = _default_ssl_context()
            for pem_text in trusted_ca_pems:
                ctx.load_verify_locations(cadata=pem_text)
            for ca_path in trusted_ca_files:
                ctx.load_verify_locations(cadata=Path(ca_path).read_text(encoding="utf-8"))
            self.ssl_context = ctx
        else:
            self.ssl_context = None
        self._server: _UnixEgressServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> EphemeralEgressProxy:
        self.socket_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.socket_path.exists():
            self.socket_path.unlink()
        old_umask = os.umask(0o077)
        try:
            self._server = _UnixEgressServer(
                str(self.socket_path),
                allowed_domains=self.allowed_domains,
                max_bytes=self.max_bytes,
                audit_callback=self.audit_callback,
                resolver=self.resolver,
                connector=self.connector,
                ssl_context=self.ssl_context,
            )
        finally:
            os.umask(old_umask)
        os.chmod(self.socket_path, 0o600)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        with suppress(OSError):
            self.socket_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Model HTTP CONNECT proxies
# ---------------------------------------------------------------------------


def validate_connect_target(
    target: str,
    *,
    allowed_hosts: frozenset[str] = AGY_MODEL_API_HOSTS,
) -> tuple[str, int]:
    """Validate a CONNECT authority against the client's model host allowlist (port 443)."""
    cleaned = target.strip()
    if (
        not cleaned
        or len(cleaned) > 512
        or any(ch in cleaned for ch in (" ", "\t", "\r", "\n", "\x00", "/", "@", "[", "]"))
    ):
        raise EgressPolicyError(
            "MODEL_PROXY_INVALID_TARGET",
            f"invalid CONNECT target: {target!r}",
            403,
        )
    if cleaned.count(":") != 1:
        raise EgressPolicyError(
            "MODEL_PROXY_INVALID_TARGET",
            f"CONNECT target must be '<host>:443': {target!r}",
            403,
        )
    host_raw, port_raw = cleaned.split(":", 1)
    if not port_raw.isdigit():
        raise EgressPolicyError(
            "MODEL_PROXY_PORT_FORBIDDEN",
            f"invalid CONNECT port: {port_raw!r}",
            403,
        )
    port = int(port_raw)
    if port != 443:
        raise EgressPolicyError(
            "MODEL_PROXY_PORT_FORBIDDEN",
            f"only port 443 is permitted on model CONNECT proxy (got {port})",
            403,
        )

    host = host_raw.rstrip(".").lower()
    if not host:
        raise EgressPolicyError("MODEL_PROXY_INVALID_TARGET", "missing CONNECT host", 403)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise EgressPolicyError(
            "MODEL_PROXY_IP_FORBIDDEN",
            f"raw IP literals are forbidden on model CONNECT proxy: {host}",
            403,
        )

    if host not in allowed_hosts:
        raise EgressPolicyError(
            "MODEL_PROXY_HOST_FORBIDDEN",
            f"host {host!r} is not in the model API allowlist",
            403,
        )
    return host, port


def _read_http_head(sock: socket.socket, *, max_bytes: int = MAX_CONNECT_HEADER_BYTES) -> bytes:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise EgressPolicyError(
                "MODEL_PROXY_HEADER_TOO_LARGE",
                "HTTP request headers exceeded limit",
                400,
            )
    return bytes(buf)


def _send_proxy_error(sock: socket.socket, status: int, code: str, reason: str) -> None:
    status_text = {400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway"}.get(status, "Forbidden")
    body = f"{code}: {reason}\n".encode("utf-8", errors="replace")
    header = (
        f"HTTP/1.1 {status} {status_text}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"X-Research-Proxy-Error: {code}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    with suppress(OSError):
        sock.sendall(header + body)


class _ModelConnectServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        *,
        unix_socket: Path | None = None,
        upstream_proxy: tuple[str, int] = DEFAULT_UPSTREAM_MODEL_PROXY,
        allowed_hosts: frozenset[str] = AGY_MODEL_API_HOSTS,
        connect_timeout: float = 10.0,
        audit_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.upstream_proxy = upstream_proxy
        self.allowed_hosts = allowed_hosts
        self.connect_timeout = connect_timeout
        self.audit_callback = audit_callback
        self.stop_event = threading.Event()
        if unix_socket is not None:
            self.address_family = socket.AF_UNIX
        super().__init__(str(unix_socket) if unix_socket is not None else ("127.0.0.1", 0), _ModelConnectHandler)


class _ModelConnectHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: _ModelConnectServer = self.server  # type: ignore[assignment]
        client_sock: socket.socket = self.request
        client_sock.settimeout(server.connect_timeout)
        upstream_sock: socket.socket | None = None
        audit_entry: dict[str, Any] = {
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "event": "model_connect_proxy",
        }
        try:
            raw_head = _read_http_head(client_sock)
            head_end = raw_head.find(b"\r\n\r\n")
            if head_end == -1:
                raise EgressPolicyError("MODEL_PROXY_INVALID_REQUEST", "incomplete HTTP request", 400)
            head_bytes = raw_head[:head_end]
            trailing = raw_head[head_end + 4 :]
            lines = head_bytes.decode("iso-8859-1").split("\r\n")
            if not lines:
                raise EgressPolicyError("MODEL_PROXY_INVALID_REQUEST", "empty HTTP request line", 400)
            parts = lines[0].split()
            if len(parts) != 3:
                raise EgressPolicyError("MODEL_PROXY_INVALID_REQUEST", "malformed HTTP request line", 400)
            method, target, version = parts
            audit_entry.update(method=method, target=target)
            if not version.startswith("HTTP/1."):
                raise EgressPolicyError("MODEL_PROXY_INVALID_REQUEST", f"unsupported HTTP version: {version}", 400)
            if method != "CONNECT":
                raise EgressPolicyError(
                    "MODEL_PROXY_METHOD_FORBIDDEN",
                    f"only CONNECT is permitted on model proxy (got {method!r})",
                    403,
                )

            host, port = validate_connect_target(target, allowed_hosts=server.allowed_hosts)
            try:
                upstream_sock = socket.create_connection(server.upstream_proxy, timeout=server.connect_timeout)
                upstream_sock.settimeout(server.connect_timeout)
                connect_req = (
                    f"CONNECT {host}:{port} HTTP/1.1\r\n"
                    f"Host: {host}:{port}\r\n"
                    f"Proxy-Connection: Keep-Alive\r\n\r\n"
                ).encode("ascii")
                upstream_sock.sendall(connect_req)
                up_head = _read_http_head(upstream_sock)
                up_end = up_head.find(b"\r\n\r\n")
                if up_end == -1:
                    raise EgressPolicyError("MODEL_PROXY_UPSTREAM_ERROR", "incomplete upstream CONNECT response", 502)
                up_status_line = up_head[:up_end].split(b"\r\n", 1)[0].decode("iso-8859-1")
                up_parts = up_status_line.split(None, 2)
                if len(up_parts) < 2 or up_parts[1] != "200":
                    raise EgressPolicyError(
                        "MODEL_PROXY_UPSTREAM_REFUSED",
                        f"upstream proxy refused CONNECT: {up_status_line}",
                        502,
                    )
                up_trailing = up_head[up_end + 4 :]
            except EgressPolicyError:
                raise
            except OSError as exc:
                raise EgressPolicyError(
                    "MODEL_PROXY_UPSTREAM_UNAVAILABLE",
                    f"failed to reach upstream model proxy: {exc}",
                    502,
                ) from exc

            client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if trailing:
                upstream_sock.sendall(trailing)
            if up_trailing:
                client_sock.sendall(up_trailing)

            audit_entry.update(allowed=True, host=host, port=port)
            self._relay(client_sock, upstream_sock, server.stop_event)
        except EgressPolicyError as exc:
            audit_entry.update(allowed=False, status=exc.status, code=exc.code, reason=exc.reason)
            _send_proxy_error(client_sock, exc.status, exc.code, exc.reason)
        except OSError:
            pass
        finally:
            if upstream_sock is not None:
                with suppress(OSError):
                    upstream_sock.close()
            if server.audit_callback is not None:
                with suppress(Exception):
                    server.audit_callback(audit_entry)

    @staticmethod
    def _relay(sock_a: socket.socket, sock_b: socket.socket, stop_event: threading.Event) -> None:
        sock_a.setblocking(False)
        sock_b.setblocking(False)
        sockets = [sock_a, sock_b]
        while not stop_event.is_set():
            try:
                readable, _, exceptional = select.select(sockets, [], sockets, 0.25)
            except (OSError, ValueError):
                break
            if exceptional:
                break
            for src in readable:
                dst = sock_b if src is sock_a else sock_a
                try:
                    data = src.recv(65536)
                except BlockingIOError:
                    continue
                except OSError:
                    return
                if not data:
                    return
                dst.setblocking(True)
                try:
                    dst.sendall(data)
                except OSError:
                    return
                finally:
                    dst.setblocking(False)


class EphemeralModelConnectProxy:
    """Task-scoped loopback HTTP CONNECT proxy strictly allowing AGY model API hosts."""

    def __init__(
        self,
        *,
        upstream_proxy: tuple[str, int] = DEFAULT_UPSTREAM_MODEL_PROXY,
        allowed_hosts: frozenset[str] = AGY_MODEL_API_HOSTS,
        connect_timeout: float = 10.0,
        audit_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.upstream_proxy = upstream_proxy
        self.allowed_hosts = allowed_hosts
        self.connect_timeout = connect_timeout
        self.audit_callback = audit_callback
        self._server: _ModelConnectServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        if self._server is None:
            raise RuntimeError("model proxy is not started")
        return str(self._server.server_address[0])

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("model proxy is not started")
        return int(self._server.server_address[1])

    @property
    def proxy_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self, *, unix_socket: Path | None = None) -> EphemeralModelConnectProxy:
        self._server = _ModelConnectServer(
            unix_socket=unix_socket,
            upstream_proxy=self.upstream_proxy,
            allowed_hosts=self.allowed_hosts,
            connect_timeout=self.connect_timeout,
            audit_callback=self.audit_callback,
        )
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.stop_event.set()
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> EphemeralModelConnectProxy:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


@contextmanager
def codex_model_connect_socket(
    *, upstream_proxy: tuple[str, int] = DEFAULT_UPSTREAM_MODEL_PROXY,
) -> Iterator[Path]:
    """Serve Codex model and refresh CONNECT requests on a private session socket."""
    with tempfile.TemporaryDirectory(prefix="at-codex-connect-") as directory:
        path = Path(directory) / "model.sock"
        proxy = EphemeralModelConnectProxy(upstream_proxy=upstream_proxy, allowed_hosts=CODEX_MODEL_API_HOSTS)
        proxy.start(unix_socket=path)
        try:
            yield path
        finally:
            proxy.stop()


__all__ = [
    "AGY_MODEL_API_HOSTS",
    "CODEX_MODEL_API_HOSTS",
    "ALLOWED_METHODS",
    "ALLOWED_POST_CONTENT_TYPES",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_UPSTREAM_MODEL_PROXY",
    "HARD_MAX_RESPONSE_BYTES",
    "MAX_POST_BODY_BYTES",
    "MAX_REDIRECTS",
    "MAX_REFERER_BYTES",
    "MAX_RESPONSE_BYTES",
    "EgressPolicyError",
    "EphemeralEgressProxy",
    "EphemeralModelConnectProxy",
    "codex_model_connect_socket",
    "perform_controlled_fetch",
    "validate_connect_target",
    "validate_egress_referer",
    "validate_egress_url",
]
