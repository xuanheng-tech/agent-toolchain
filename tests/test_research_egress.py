from __future__ import annotations

import base64
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_toolchain import research_egress as egress
from agent_toolchain import research_egress_client as egress_client


def _generate_self_signed_cert(cert_dir: Path, cn: str, san: str) -> tuple[Path, Path]:
    cert_path = cert_dir / f"{cn}.crt"
    key_path = cert_dir / f"{cn}.key"
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-days",
        "1",
        "-subj",
        f"/CN={cn}",
        "-addext",
        f"subjectAltName={san}",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"openssl failed: {res.stderr}")
    return cert_path, key_path


def _make_sample_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.txt", "synthetic research payload\n")
        zf.writestr("raw.bin", bytes(range(256)))
    return buf.getvalue()


SAMPLE_PDF = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Length 12 >>\nstream\n\x00\xff\xfe\x80\x81\x82hello\nendstream\nendobj\n%%EOF\n"
SAMPLE_ZIP = _make_sample_zip()
SAMPLE_RANDOM = bytes((i * 37 + 13) % 256 for i in range(16384))


class _LocalHTTPSServer:
    """Live TLS test server supporting binary payloads, redirects, truncation, and incomplete reads."""

    def __init__(self, cert_path: Path, key_path: Path) -> None:
        self.observed_hosts: list[str] = []
        self.observed_sni: list[str | None] = []
        self.observed_referers: list[str | None] = []
        self.observed_posts: list[dict[str, object]] = []
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                outer.observed_hosts.append(self.headers.get("Host", ""))
                outer.observed_referers.append(self.headers.get("Referer"))
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Length", str(len(SAMPLE_PDF)))
                self.send_header("Connection", "close")
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                outer.observed_hosts.append(self.headers.get("Host", ""))
                outer.observed_referers.append(self.headers.get("Referer"))
                clen = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(clen) if clen > 0 else b""
                outer.observed_posts.append(
                    {
                        "path": self.path,
                        "content_type": self.headers.get("Content-Type"),
                        "referer": self.headers.get("Referer"),
                        "authorization": self.headers.get("Authorization"),
                        "cookie": self.headers.get("Cookie"),
                        "body": raw_body.decode("utf-8", errors="replace"),
                    }
                )
                if self.path == "/redirect-post":
                    self._send_redirect("https://allowed.example.test/echo-host")
                    return
                if self.path in {"/api/form-query", "/api/json-query"}:
                    echo = json.dumps(outer.observed_posts[-1], sort_keys=True).encode("utf-8")
                    self._send_bytes(200, echo, "application/json")
                    return
                self._send_bytes(404, b"unknown-post", "text/plain")

            def do_GET(self) -> None:  # noqa: N802
                outer.observed_hosts.append(self.headers.get("Host", ""))
                outer.observed_referers.append(self.headers.get("Referer"))
                if self.path == "/binary.pdf":
                    self._send_bytes(200, SAMPLE_PDF, "application/pdf")
                elif self.path == "/archive.zip":
                    self._send_bytes(200, SAMPLE_ZIP, "application/zip")
                elif self.path == "/random.bin":
                    self._send_bytes(200, SAMPLE_RANDOM, "application/octet-stream")
                elif self.path == "/large-2mib.pdf":
                    big = b"%PDF-1.7\n" + (b"\x00\xffAB" * (512 * 1024)) + b"\n%%EOF\n"
                    self._send_bytes(200, big, "application/pdf")
                elif self.path == "/require-referer":
                    ref = self.headers.get("Referer")
                    if not ref:
                        self._send_bytes(403, b"referer required", "text/plain")
                    else:
                        self._send_bytes(200, f"referer={ref}".encode(), "text/plain")
                elif self.path == "/echo-host":
                    body = f"host={self.headers.get('Host', '')}".encode()
                    self._send_bytes(200, body, "text/plain")
                elif self.path == "/redirect-ok":
                    self._send_redirect("https://redir.example.test/echo-host")
                elif self.path == "/redirect-disallowed":
                    self._send_redirect("https://evil.example.test/secret")
                elif self.path == "/redirect-http":
                    self._send_redirect("http://allowed.example.test/binary.pdf")
                elif self.path == "/redirect-private":
                    self._send_redirect("https://rebind-hop.example.test/echo-host")
                elif self.path == "/redirect-loop":
                    self._send_redirect("https://allowed.example.test/redirect-loop")
                elif self.path == "/oversize-declared":
                    payload = b"X" * 8192
                    self._send_bytes(200, payload, "application/octet-stream")
                elif self.path == "/oversize-stream":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    try:
                        self.wfile.write(b"Y" * 4096)
                        self.wfile.flush()
                    except OSError:
                        pass
                elif self.path == "/incomplete":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", "4000")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b"Z" * 200)
                    self.wfile.flush()
                    self.close_connection = True
                elif self.path == "/slow":
                    time.sleep(1.2)
                    self._send_bytes(200, b"late", "text/plain")
                elif self.path == "/dup-content-length":
                    self.wfile.write(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/plain\r\n"
                        b"Content-Length: 5\r\n"
                        b"Content-Length: 10\r\n"
                        b"Connection: close\r\n\r\n"
                        b"hello"
                    )
                    self.wfile.flush()
                    self.close_connection = True
                elif self.path == "/chunked-with-cl":
                    self.wfile.write(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/plain\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Content-Length: 5\r\n"
                        b"Connection: close\r\n\r\n"
                        b"5\r\nhello\r\n0\r\n\r\n"
                    )
                    self.wfile.flush()
                    self.close_connection = True
                elif self.path == "/not-found":
                    self._send_bytes(404, b"missing", "text/plain")
                else:
                    self._send_bytes(404, b"unknown", "text/plain")

            def _send_bytes(self, status: int, body: bytes, ctype: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(body)
                    self.wfile.flush()
                except OSError:
                    pass

            def _send_redirect(self, location: str) -> None:
                self.send_response(302)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        ctx.sni_callback = self._on_sni

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.socket = ctx.wrap_socket(self._httpd.socket, server_side=True)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def _on_sni(self, _sock: ssl.SSLSocket, server_name: str | None, _ctx: ssl.SSLContext) -> None:
        self.observed_sni.append(server_name)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


class _DummyUpstreamConnectProxy:
    """Local mock upstream HTTP CONNECT server echoing tunnel bytes with an 'ECHO:' prefix."""

    def __init__(self) -> None:
        self.received_targets: list[str] = []
        outer = self

        class _Server(socket.socket):
            pass

        self._stop = threading.Event()
        self._listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen.bind(("127.0.0.1", 0))
        self._listen.listen(16)
        self._listen.settimeout(0.2)
        self.port = int(self._listen.getsockname()[1])
        self._thread = threading.Thread(target=self._serve, daemon=True)

        def _handle_client(conn: socket.socket) -> None:
            try:
                conn.settimeout(3.0)
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                line = buf.split(b"\r\n", 1)[0].decode("ascii")
                parts = line.split()
                if len(parts) == 3 and parts[0] == "CONNECT":
                    outer.received_targets.append(parts[1])
                    conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    payload = conn.recv(4096)
                    if payload:
                        conn.sendall(b"ECHO:" + payload)
            except OSError:
                pass
            finally:
                conn.close()

        self._handle_client = _handle_client

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._listen.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._listen.close()
        self._thread.join(timeout=2.0)


class ResearchEgressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        cert_dir = Path(cls._tmpdir.name)
        cls.cert_path, cls.key_path = _generate_self_signed_cert(
            cert_dir,
            "allowed.example.test",
            "DNS:allowed.example.test,DNS:redir.example.test,DNS:rebind-hop.example.test",
        )
        cls.client_ssl = ssl.create_default_context(cafile=str(cls.cert_path))
        cls.client_ssl.check_hostname = True
        cls.client_ssl.verify_mode = ssl.CERT_REQUIRED

        cls.server = _LocalHTTPSServer(cls.cert_path, cls.key_path)
        cls.server.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls._tmpdir.cleanup()

    def _make_pinned_connector(self, expected_ip: str = "93.184.216.34"):
        seen_addrs: list[tuple[str, int]] = []

        def connector(addr: tuple[str, int], timeout: float) -> socket.socket:
            seen_addrs.append(addr)
            self.assertEqual(addr, (expected_ip, 443), f"unexpected raw connect target: {addr}")
            return socket.create_connection(("127.0.0.1", self.server.port), timeout=timeout)

        return connector, seen_addrs

    def test_dns_pinned_connection_immune_to_connection_stage_dns_rebinding(self) -> None:
        # Resolver toggles from public IP on call 1 to loopback 127.0.0.1 on any second call.
        calls: list[str] = []

        def toggling_resolver(host: str, port: int, type: int = 0):  # noqa: A002
            calls.append(host)
            ip = "93.184.216.34" if len(calls) == 1 else "127.0.0.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

        connector, seen_addrs = self._make_pinned_connector("93.184.216.34")
        self.server.observed_sni.clear()
        self.server.observed_hosts.clear()

        resp = egress.perform_controlled_fetch(
            "https://allowed.example.test/echo-host",
            allowed_domains=("allowed.example.test",),
            resolver=toggling_resolver,
            connector=connector,
            ssl_context=self.client_ssl,
        )
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(resp["status"], 200)
        self.assertEqual(calls, ["allowed.example.test"])  # Resolved ONCE only!
        self.assertEqual(seen_addrs, [("93.184.216.34", 443)])  # Pinned public IP only!
        self.assertEqual(resp["connected_ip"], "93.184.216.34")
        self.assertEqual(self.server.observed_sni[-1], "allowed.example.test")
        self.assertEqual(self.server.observed_hosts[-1], "allowed.example.test")

    def test_tls_hostname_mismatch_fails_closed(self) -> None:
        connector, _ = self._make_pinned_connector("93.184.216.34")

        def resolver(host: str, port: int, type: int = 0):  # noqa: A002
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        with self.assertRaises(egress.EgressPolicyError) as ctx:
            egress.perform_controlled_fetch(
                "https://wrong-cn.example.test/echo-host",
                allowed_domains=("wrong-cn.example.test",),
                resolver=resolver,
                connector=connector,
                ssl_context=self.client_ssl,
            )
        self.assertEqual(ctx.exception.code, "EGRESS_TLS_VERIFICATION_FAILED")

    def test_proxy_env_pollution_is_completely_ignored(self) -> None:
        connector, seen_addrs = self._make_pinned_connector("93.184.216.34")

        def resolver(host: str, port: int, type: int = 0):  # noqa: A002
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        poisoned = {
            "HTTP_PROXY": "http://127.0.0.1:1",
            "HTTPS_PROXY": "http://127.0.0.1:1",
            "ALL_PROXY": "http://127.0.0.1:1",
            "http_proxy": "http://127.0.0.1:1",
            "https_proxy": "http://127.0.0.1:1",
            "all_proxy": "http://127.0.0.1:1",
        }
        with mock.patch.dict(os.environ, poisoned, clear=False):
            resp = egress.perform_controlled_fetch(
                "https://allowed.example.test/echo-host",
                allowed_domains=("allowed.example.test",),
                resolver=resolver,
                connector=connector,
                ssl_context=self.client_ssl,
            )
        self.assertTrue(resp["ok"])
        self.assertEqual(seen_addrs, [("93.184.216.34", 443)])

    def test_forbidden_ip_classes_schemes_ports_and_methods_blocked(self) -> None:
        forbidden_ips = [
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.20",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::ffff:100.64.0.1",
            "64:ff9b::127.0.0.1",
            "224.0.0.1",
            "0.0.0.0",
        ]
        for bad_ip in forbidden_ips:
            with self.subTest(bad_ip=bad_ip), self.assertRaises(egress.EgressPolicyError) as ctx:
                egress.validate_egress_url(
                    "https://allowed.example.test/data",
                    allowed_domains=("allowed.example.test",),
                    resolver=lambda h, p, type=0, _ip=bad_ip: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_ip, p))],
                )
            self.assertEqual(ctx.exception.code, "EGRESS_PRIVATE_IP_BLOCKED")

        bad_urls = [
            ("http://allowed.example.test/", "EGRESS_SCHEME_BLOCKED"),
            ("https://allowed.example.test:8443/", "EGRESS_PORT_BLOCKED"),
            ("https://user:pass@allowed.example.test/", "EGRESS_CREDENTIALS_BLOCKED"),
            ("https://127.0.0.1/", "EGRESS_PRIVATE_IP_BLOCKED"),
            ("https://93.184.216.34/", "EGRESS_IP_LITERAL_BLOCKED"),
            ("https://localhost/", "EGRESS_INTERNAL_HOST_BLOCKED"),
            ("https://db.internal/", "EGRESS_INTERNAL_HOST_BLOCKED"),
            ("https://evil.example.test/", "EGRESS_DOMAIN_NOT_ALLOWED"),
        ]
        for bad_url, expected_code in bad_urls:
            with self.subTest(bad_url=bad_url), self.assertRaises(egress.EgressPolicyError) as ctx:
                egress.validate_egress_url(bad_url, allowed_domains=("allowed.example.test",))
            self.assertEqual(ctx.exception.code, expected_code)

        for method in ("PUT", "DELETE", "PATCH"):
            with self.subTest(method=method), self.assertRaises(egress.EgressPolicyError) as ctx:
                egress.perform_controlled_fetch(
                    "https://allowed.example.test/",
                    method=method,
                    allowed_domains=("allowed.example.test",),
                )
            self.assertEqual(ctx.exception.code, "EGRESS_METHOD_BLOCKED")

        # Bare POST without allowed Content-Type is rejected fail-closed.
        with self.assertRaises(egress.EgressPolicyError) as ctx_post_ct:
            egress.perform_controlled_fetch(
                "https://allowed.example.test/api/json-query",
                method="POST",
                allowed_domains=("allowed.example.test",),
            )
        self.assertEqual(ctx_post_ct.exception.code, "EGRESS_CONTENT_TYPE_FORBIDDEN")

    def test_redirect_per_hop_revalidation_and_hop_limit(self) -> None:
        connector, _ = self._make_pinned_connector("93.184.216.34")

        def resolver(host: str, port: int, type: int = 0):  # noqa: A002
            if host == "rebind-hop.example.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        # Allowed redirect hop succeeds and sends updated Host + SNI.
        ok = egress.perform_controlled_fetch(
            "https://allowed.example.test/redirect-ok",
            allowed_domains=("allowed.example.test", "redir.example.test"),
            resolver=resolver,
            connector=connector,
            ssl_context=self.client_ssl,
        )
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["final_url"], "https://redir.example.test/echo-host")

        # Redirect to non-allowlisted domain is blocked on hop 2.
        with self.assertRaises(egress.EgressPolicyError) as ctx_dom:
            egress.perform_controlled_fetch(
                "https://allowed.example.test/redirect-disallowed",
                allowed_domains=("allowed.example.test",),
                resolver=resolver,
                connector=connector,
                ssl_context=self.client_ssl,
            )
        self.assertEqual(ctx_dom.exception.code, "EGRESS_DOMAIN_NOT_ALLOWED")

        # Redirect downgrading to HTTP is blocked on hop 2.
        with self.assertRaises(egress.EgressPolicyError) as ctx_http:
            egress.perform_controlled_fetch(
                "https://allowed.example.test/redirect-http",
                allowed_domains=("allowed.example.test",),
                resolver=resolver,
                connector=connector,
                ssl_context=self.client_ssl,
            )
        self.assertEqual(ctx_http.exception.code, "EGRESS_SCHEME_BLOCKED")

        # Redirect to allowlisted domain resolving to 127.0.0.1 is blocked on hop 2.
        with self.assertRaises(egress.EgressPolicyError) as ctx_ip:
            egress.perform_controlled_fetch(
                "https://allowed.example.test/redirect-private",
                allowed_domains=("allowed.example.test", "rebind-hop.example.test"),
                resolver=resolver,
                connector=connector,
                ssl_context=self.client_ssl,
            )
        self.assertEqual(ctx_ip.exception.code, "EGRESS_PRIVATE_IP_BLOCKED")

        # Infinite redirect loop stops at MAX_REDIRECTS.
        with self.assertRaises(egress.EgressPolicyError) as ctx_loop:
            egress.perform_controlled_fetch(
                "https://allowed.example.test/redirect-loop",
                allowed_domains=("allowed.example.test",),
                resolver=resolver,
                connector=connector,
                ssl_context=self.client_ssl,
            )
        self.assertEqual(ctx_loop.exception.code, "EGRESS_TOO_MANY_REDIRECTS")

    def test_ambiguous_content_length_and_chunked_smuggling_headers_rejected(self) -> None:
        connector, _ = self._make_pinned_connector("93.184.216.34")

        def resolver(host: str, port: int, type: int = 0):  # noqa: A002
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        for path in ("/dup-content-length", "/chunked-with-cl"):
            with self.subTest(path=path), self.assertRaises(egress.EgressPolicyError) as ctx:
                egress.perform_controlled_fetch(
                    f"https://allowed.example.test{path}",
                    allowed_domains=("allowed.example.test",),
                    resolver=resolver,
                    connector=connector,
                    ssl_context=self.client_ssl,
                )
            self.assertEqual(ctx.exception.code, "EGRESS_INVALID_CONTENT_LENGTH")

    def test_binary_integrity_truncation_incomplete_read_and_client_over_uds(self) -> None:
        connector, _ = self._make_pinned_connector("93.184.216.34")

        def resolver(host: str, port: int, type: int = 0):  # noqa: A002
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        audit_events: list[dict[str, object]] = []
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "egress.sock"
            with egress.EphemeralEgressProxy(
                sock_path,
                allowed_domains=("allowed.example.test",),
                max_bytes=1024 * 1024,
                audit_callback=audit_events.append,
                resolver=resolver,
                connector=connector,
                ssl_context=self.client_ssl,
            ):
                # Lossless binary PDF, ZIP, and random non-UTF-8 bytes.
                for path, expected in (
                    ("/binary.pdf", SAMPLE_PDF),
                    ("/archive.zip", SAMPLE_ZIP),
                    ("/random.bin", SAMPLE_RANDOM),
                ):
                    raw, meta = egress_client.fetch_bytes(
                        f"https://allowed.example.test{path}",
                        socket_path=str(sock_path),
                    )
                    self.assertEqual(raw, expected)
                    self.assertTrue(meta["complete"])
                    self.assertFalse(meta["truncated"])
                    self.assertEqual(meta["body_sha256"], hashlib.sha256(expected).hexdigest())

                # Atomic lossless file download + symlink/overwrite refusal.
                out_file = Path(td) / "downloaded.zip"
                dl = egress_client.download_file(
                    "https://allowed.example.test/archive.zip",
                    out_file,
                    socket_path=str(sock_path),
                )
                self.assertEqual(out_file.read_bytes(), SAMPLE_ZIP)
                self.assertEqual(dl["sha256"], hashlib.sha256(SAMPLE_ZIP).hexdigest())

                with self.assertRaises(egress_client.EgressFetchError) as ctx_exist:
                    egress_client.download_file(
                        "https://allowed.example.test/archive.zip",
                        out_file,
                        socket_path=str(sock_path),
                    )
                self.assertEqual(ctx_exist.exception.code, "EGRESS_DESTINATION_EXISTS")

                sym_dest = Path(td) / "sym.zip"
                sym_dest.symlink_to(out_file)
                with self.assertRaises(egress_client.EgressFetchError) as ctx_sym:
                    egress_client.download_file(
                        "https://allowed.example.test/archive.zip",
                        sym_dest,
                        socket_path=str(sock_path),
                        overwrite=True,
                    )
                self.assertEqual(ctx_sym.exception.code, "EGRESS_UNSAFE_DESTINATION")

                # Declared Content-Length > max_bytes fails explicitly (never ok=True!).
                resp_big_decl = egress_client.fetch_response(
                    "https://allowed.example.test/oversize-declared",
                    socket_path=str(sock_path),
                    max_bytes=1024,
                )
                self.assertFalse(resp_big_decl["ok"])
                self.assertFalse(resp_big_decl["complete"])
                self.assertTrue(resp_big_decl["truncated"])
                self.assertEqual(resp_big_decl["code"], "EGRESS_RESPONSE_TOO_LARGE")
                with self.assertRaises(egress_client.EgressFetchError) as ctx_big1:
                    egress_client.fetch_bytes(
                        "https://allowed.example.test/oversize-declared",
                        socket_path=str(sock_path),
                        max_bytes=1024,
                    )
                self.assertEqual(ctx_big1.exception.code, "EGRESS_RESPONSE_TOO_LARGE")

                # Streaming body > max_bytes fails explicitly.
                resp_big_stream = egress_client.fetch_response(
                    "https://allowed.example.test/oversize-stream",
                    socket_path=str(sock_path),
                    max_bytes=1024,
                )
                self.assertFalse(resp_big_stream["ok"])
                self.assertFalse(resp_big_stream["complete"])
                self.assertTrue(resp_big_stream["truncated"])
                self.assertEqual(resp_big_stream["code"], "EGRESS_RESPONSE_TOO_LARGE")

                # Premature EOF before Content-Length fails explicitly.
                resp_inc = egress_client.fetch_response(
                    "https://allowed.example.test/incomplete",
                    socket_path=str(sock_path),
                )
                self.assertFalse(resp_inc["ok"])
                self.assertFalse(resp_inc["complete"])
                self.assertTrue(resp_inc["truncated"])
                self.assertEqual(resp_inc["code"], "EGRESS_INCOMPLETE_RESPONSE")
                with self.assertRaises(egress_client.EgressFetchError) as ctx_inc:
                    egress_client.fetch_bytes(
                        "https://allowed.example.test/incomplete",
                        socket_path=str(sock_path),
                    )
                self.assertEqual(ctx_inc.exception.code, "EGRESS_INCOMPLETE_RESPONSE")

                # Timeout enforcement.
                resp_to = egress_client.fetch_response(
                    "https://allowed.example.test/slow",
                    socket_path=str(sock_path),
                    timeout=0.25,
                )
                self.assertFalse(resp_to["ok"])
                self.assertEqual(resp_to["code"], "EGRESS_TIMEOUT")

        # Client refuses corrupted SHA-256 response even if server claims ok=True.
        with mock.patch.object(
            egress_client,
            "fetch_response",
            return_value={
                "ok": True,
                "status": 200,
                "complete": True,
                "truncated": False,
                "body_b64": "aGVsbG8=",
                "body_bytes_len": 5,
                "body_sha256": "0" * 64,
            },
        ), self.assertRaises(egress_client.EgressFetchError) as ctx_sha:
            egress_client.fetch_bytes("https://allowed.example.test/binary.pdf")
        self.assertEqual(ctx_sha.exception.code, "EGRESS_INTEGRITY_MISMATCH")

        self.assertGreaterEqual(len(audit_events), 8)

    def test_model_only_connect_proxy_allow_and_deny(self) -> None:
        upstream = _DummyUpstreamConnectProxy()
        upstream.start()
        self.addCleanup(upstream.stop)

        with egress.EphemeralModelConnectProxy(upstream_proxy=("127.0.0.1", upstream.port)) as proxy:
            # Allowed AGY model API host -> 200 and bidirectional relay works.
            for host in ("cloudcode-pa.googleapis.com", "oauth2.googleapis.com"):
                with socket.create_connection((proxy.host, proxy.port), timeout=3.0) as s:
                    s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode("ascii"))
                    head = s.recv(4096)
                    self.assertIn(b"200 Connection Established", head)
                    s.sendall(b"ping-model-api")
                    echoed = s.recv(4096)
                    self.assertEqual(echoed, b"ECHO:ping-model-api")
            self.assertEqual(
                upstream.received_targets,
                ["cloudcode-pa.googleapis.com:443", "oauth2.googleapis.com:443"],
            )

            # Denied targets must return 403 and NEVER reach upstream!
            denied_requests = [
                (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", b"MODEL_PROXY_HOST_FORBIDDEN"),
                (b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n", b"MODEL_PROXY_IP_FORBIDDEN"),
                (b"CONNECT 8.8.8.8:443 HTTP/1.1\r\nHost: 8.8.8.8:443\r\n\r\n", b"MODEL_PROXY_IP_FORBIDDEN"),
                (
                    b"CONNECT cloudcode-pa.googleapis.com:8443 HTTP/1.1\r\nHost: cloudcode-pa.googleapis.com:8443\r\n\r\n",
                    b"MODEL_PROXY_PORT_FORBIDDEN",
                ),
                (
                    b"GET http://cloudcode-pa.googleapis.com/ HTTP/1.1\r\nHost: cloudcode-pa.googleapis.com\r\n\r\n",
                    b"MODEL_PROXY_METHOD_FORBIDDEN",
                ),
                (
                    b"POST http://oauth2.googleapis.com/token HTTP/1.1\r\nHost: oauth2.googleapis.com\r\n\r\n",
                    b"MODEL_PROXY_METHOD_FORBIDDEN",
                ),
            ]
            for raw_req, expected_code in denied_requests:
                with self.subTest(expected_code=expected_code), socket.create_connection(
                    (proxy.host, proxy.port), timeout=3.0
                ) as s:
                    s.sendall(raw_req)
                    reply = s.recv(4096)
                    self.assertIn(b"403 Forbidden", reply)
                    self.assertIn(expected_code, reply)

            # Upstream received ZERO forbidden requests.
            self.assertEqual(len(upstream.received_targets), 2)

    def test_codex_unix_model_proxy_allowlist_and_cleanup(self):
        upstream = _DummyUpstreamConnectProxy()
        upstream.start()
        self.addCleanup(upstream.stop)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "model.sock"
        self.assertEqual(egress.CODEX_MODEL_API_HOSTS, {"chatgpt.com"})
        with egress.EphemeralModelConnectProxy(
            socket_path=path, upstream_proxy=("127.0.0.1", upstream.port),
            allowed_hosts=egress.CODEX_MODEL_API_HOSTS,
        ):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            cases = [
                ("CONNECT chatgpt.com:443", b"200 Connection Established"),
                ("CONNECT auth.openai.com:443", b"403 Forbidden"),
                ("CONNECT ab.chatgpt.com:443", b"403 Forbidden"),
                ("CONNECT example.org:443", b"403 Forbidden"),
                ("CONNECT 8.8.8.8:443", b"403 Forbidden"),
                ("CONNECT chatgpt.com:80", b"403 Forbidden"),
                ("GET /", b"403 Forbidden"),
            ]
            for request, expected in cases:
                with self.subTest(request=request), socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(3)
                    client.connect(str(path))
                    client.sendall(f"{request} HTTP/1.1\r\n\r\n".encode("ascii"))
                    self.assertIn(expected, client.recv(4096))
                    if expected.startswith(b"200"):
                        client.sendall(b"fixture")
                        self.assertEqual(client.recv(4096), b"ECHO:fixture")
        self.assertEqual(upstream.received_targets, ["chatgpt.com:443"])
        self.assertFalse(path.exists())

    def test_egress_50mib_limit_controlled_referer_and_public_query_post(self) -> None:
        # 1. Verify 50 MiB response cap & 72 MiB client frame cap cover full 50 MiB base64 JSON envelope.
        self.assertEqual(egress.MAX_RESPONSE_BYTES, 50 * 1024 * 1024)
        self.assertEqual(egress.MAX_POST_BODY_BYTES, 8 * 1024)
        self.assertEqual(egress_client.MAX_FRAME_BYTES, 72 * 1024 * 1024)
        b64_50mib_size = ((50 * 1024 * 1024 + 2) // 3) * 4
        self.assertGreater(egress_client.MAX_FRAME_BYTES, b64_50mib_size + 1024 * 1024)

        connector, seen_addrs = self._make_pinned_connector("93.184.216.34")

        def resolver(host: str, port: int, type: int = 0):  # noqa: A002
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        self.server.observed_posts.clear()
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "egress-post.sock"
            with egress.EphemeralEgressProxy(
                sock_path,
                allowed_domains=("allowed.example.test", "redir.example.test"),
                resolver=resolver,
                connector=connector,
                ssl_context=self.client_ssl,
            ):
                # 2. Large (> 2 MiB) lossless binary PDF transfer + SHA-256 verification.
                expected_big = b"%PDF-1.7\n" + (b"\x00\xffAB" * (512 * 1024)) + b"\n%%EOF\n"
                raw_big, meta_big = egress_client.fetch_bytes(
                    "https://allowed.example.test/large-2mib.pdf",
                    socket_path=str(sock_path),
                )
                self.assertEqual(len(raw_big), len(expected_big))
                self.assertEqual(meta_big["body_sha256"], hashlib.sha256(expected_big).hexdigest())
                self.assertTrue(meta_big["complete"])
                self.assertFalse(meta_big["truncated"])

                # 3. Controlled Referer: absent -> 403, valid allowlisted HTTPS -> 200.
                no_ref = egress_client.fetch_response(
                    "https://allowed.example.test/require-referer",
                    socket_path=str(sock_path),
                )
                self.assertFalse(no_ref["ok"])
                self.assertEqual(no_ref["status"], 403)
                self.assertTrue(no_ref["complete"])

                valid_ref = "https://redir.example.test/portal/index.html"
                raw_ref, meta_ref = egress_client.fetch_bytes(
                    "https://allowed.example.test/require-referer",
                    referer=valid_ref,
                    socket_path=str(sock_path),
                )
                self.assertEqual(meta_ref["status"], 200)
                self.assertEqual(raw_ref, f"referer={valid_ref}".encode())

                # Invalid Referer values fail closed!
                bad_referers = (
                    ("http://allowed.example.test/", "EGRESS_REFERER_INVALID"),
                    ("https://allowed.example.test/ok\r\nX-Injected: 1", "EGRESS_REFERER_INVALID"),
                    ("https://user:pass@allowed.example.test/", "EGRESS_REFERER_INVALID"),
                    ("https://allowed.example.test:8443/", "EGRESS_REFERER_INVALID"),
                    ("https://93.184.216.34/", "EGRESS_REFERER_NOT_ALLOWED"),
                    ("https://evil.example.test/", "EGRESS_REFERER_NOT_ALLOWED"),
                )
                for bad_ref, expected_code in bad_referers:
                    with self.subTest(bad_ref=bad_ref):
                        resp_bad = egress_client.fetch_response(
                            "https://allowed.example.test/require-referer",
                            referer=bad_ref,
                            socket_path=str(sock_path),
                        )
                        self.assertFalse(resp_bad["ok"])
                        self.assertEqual(resp_bad["code"], expected_code)

                # 4. Controlled public query POST: form-urlencoded (CNINFO style) & JSON (CSI style).
                form_body = "stock=600519&pageNum=1&pageSize=30&tabName=fulltext"
                raw_form, meta_form = egress_client.fetch_bytes(
                    "https://allowed.example.test/api/form-query",
                    method="POST",
                    referer="https://allowed.example.test/new/commonUrl",
                    content_type="application/x-www-form-urlencoded",
                    body=form_body,
                    socket_path=str(sock_path),
                )
                self.assertEqual(meta_form["status"], 200)
                form_echo = json.loads(raw_form.decode("utf-8"))
                self.assertEqual(form_echo["content_type"], "application/x-www-form-urlencoded")
                self.assertEqual(form_echo["body"], form_body)
                self.assertEqual(form_echo["referer"], "https://allowed.example.test/new/commonUrl")
                self.assertIsNone(form_echo["authorization"])
                self.assertIsNone(form_echo["cookie"])

                json_body = json.dumps({"indexCode": "000300", "page": 1})
                raw_json, meta_json = egress_client.fetch_bytes(
                    "https://allowed.example.test/api/json-query",
                    method="POST",
                    content_type="application/json; charset=utf-8",
                    body=json_body,
                    socket_path=str(sock_path),
                )
                self.assertEqual(meta_json["status"], 200)
                json_echo = json.loads(raw_json.decode("utf-8"))
                self.assertEqual(json_echo["content_type"], "application/json; charset=utf-8")
                self.assertEqual(json.loads(json_echo["body"]), {"indexCode": "000300", "page": 1})
                self.assertIsNone(json_echo["authorization"])
                self.assertIsNone(json_echo["cookie"])

                # Invalid JSON body rejected for application/json.
                bad_json_resp = egress_client.fetch_response(
                    "https://allowed.example.test/api/json-query",
                    method="POST",
                    content_type="application/json",
                    body="{not-json",
                    socket_path=str(sock_path),
                )
                self.assertFalse(bad_json_resp["ok"])
                self.assertEqual(bad_json_resp["code"], "EGRESS_INVALID_POST_BODY")

                # POST body > 8 KiB rejected at BOTH client layer AND proxy UDS layer!
                with self.assertRaises(egress_client.EgressFetchError) as ctx_over:
                    egress_client.fetch_response(
                        "https://allowed.example.test/api/form-query",
                        method="POST",
                        content_type="application/x-www-form-urlencoded",
                        body="a=" + ("x" * 8191),
                        socket_path=str(sock_path),
                    )
                self.assertEqual(ctx_over.exception.code, "EGRESS_REQUEST_BODY_TOO_LARGE")

                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s_over:
                    s_over.settimeout(5.0)
                    s_over.connect(str(sock_path))
                    s_over.sendall(
                        (
                            json.dumps(
                                {
                                    "url": "https://allowed.example.test/api/form-query",
                                    "method": "POST",
                                    "content_type": "application/x-www-form-urlencoded",
                                    "body_b64": base64.b64encode(("a=" + ("x" * 8191)).encode("utf-8")).decode("ascii"),
                                }
                            )
                            + "\n"
                        ).encode("utf-8")
                    )
                    s_over.shutdown(socket.SHUT_WR)
                    raw_over = b""
                    while chunk := s_over.recv(4096):
                        raw_over += chunk
                oversize_proxy = json.loads(raw_over.decode("utf-8"))
                self.assertFalse(oversize_proxy["ok"])
                self.assertEqual(oversize_proxy["code"], "EGRESS_REQUEST_BODY_TOO_LARGE")

                # Disallowed Content-Type rejected!
                for bad_ct in ("text/plain", "multipart/form-data", "application/octet-stream"):
                    with self.subTest(bad_ct=bad_ct):
                        bad_ct_resp = egress_client.fetch_response(
                            "https://allowed.example.test/api/form-query",
                            method="POST",
                            content_type=bad_ct,
                            body="k=v",
                            socket_path=str(sock_path),
                        )
                        self.assertFalse(bad_ct_resp["ok"])
                        self.assertEqual(bad_ct_resp["code"], "EGRESS_CONTENT_TYPE_FORBIDDEN")

                # GET with body rejected!
                get_body_resp = egress_client.fetch_response(
                    "https://allowed.example.test/echo-host",
                    method="GET",
                    body="k=v",
                    socket_path=str(sock_path),
                )
                self.assertFalse(get_body_resp["ok"])
                self.assertEqual(get_body_resp["code"], "EGRESS_BODY_FORBIDDEN")

                # POST redirect rejected (never auto-followed)!
                post_redir = egress_client.fetch_response(
                    "https://allowed.example.test/redirect-post",
                    method="POST",
                    content_type="application/x-www-form-urlencoded",
                    body="q=1",
                    socket_path=str(sock_path),
                )
                self.assertFalse(post_redir["ok"])
                self.assertEqual(post_redir["code"], "EGRESS_POST_REDIRECT_FORBIDDEN")

                # Raw UDS attempt injecting Authorization / Cookie / headers rejected fail-closed!
                for evil_req in (
                    {"url": "https://allowed.example.test/echo-host", "headers": {"Cookie": "sid=1"}},
                    {"url": "https://allowed.example.test/echo-host", "Authorization": "Bearer secret"},
                    {"url": "https://allowed.example.test/echo-host", "Cookie": "a=b"},
                ):
                    with self.subTest(evil_keys=sorted(evil_req)):
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                            s.settimeout(5.0)
                            s.connect(str(sock_path))
                            s.sendall((json.dumps(evil_req) + "\n").encode("utf-8"))
                            s.shutdown(socket.SHUT_WR)
                            raw_reply = b""
                            while chunk := s.recv(4096):
                                raw_reply += chunk
                        reply = json.loads(raw_reply.decode("utf-8"))
                        self.assertFalse(reply["ok"])
                        self.assertEqual(reply["code"], "EGRESS_CUSTOM_HEADERS_FORBIDDEN")

                self.assertTrue(all(ip == "93.184.216.34" for ip, _p in seen_addrs))


if __name__ == "__main__":
    unittest.main()
