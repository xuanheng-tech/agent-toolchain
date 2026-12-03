from __future__ import annotations

import http.client
import http.server
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from test_research_egress import _DummyUpstreamConnectProxy, _generate_self_signed_cert

from agent_toolchain import codex_gateway, codex_runtime
from agent_toolchain import research_egress as egress
from agent_toolchain import research_workspace as rw


class GatewayTests(unittest.TestCase):
    def test_runtime_uses_native_provider_only_with_the_mounted_connect_socket(self):
        def check_responses(args, *, env, check):
            self.assertIsNone(env)
            self.assertIn('model_provider="research"', args)
            return subprocess.CompletedProcess(args, 0)

        def check_connect(args, *, env, check):
            self.assertFalse(any(arg.startswith("model_provider") for arg in args))
            self.assertIn('cli_auth_credentials_store="file"', args)
            conn = http.client.HTTPConnection(env["HTTPS_PROXY"].removeprefix("http://"), timeout=3)
            conn.set_tunnel("chatgpt.com", port=443)
            try:
                conn.connect()
                conn.sock.sendall(b"ping")
                self.assertEqual(conn.sock.recv(1024), b"ECHO:ping")
            finally:
                conn.close()
            return subprocess.CompletedProcess(args, 0)

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with (
            mock.patch.object(codex_runtime, "CONNECT_BROKER", str(root / "absent.sock")),
            mock.patch.object(codex_runtime.subprocess, "run", side_effect=check_responses),
        ):
            self.assertEqual(codex_runtime.run("fixture", "model", "high", []), 0)
        upstream = _DummyUpstreamConnectProxy()
        upstream.start()
        self.addCleanup(upstream.stop)
        with (
            egress.codex_model_connect_socket(upstream_proxy=("127.0.0.1", upstream.port)) as path,
            mock.patch.object(codex_runtime, "CONNECT_BROKER", str(path)),
            mock.patch.object(codex_runtime.subprocess, "run", side_effect=check_connect),
        ):
            self.assertEqual(codex_runtime.run("fixture", "model", "high", ["fixture prompt"]), 0)
        self.assertEqual(upstream.received_targets, ["chatgpt.com:443"])

    def test_host_selects_a_private_profile_or_the_existing_socket(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with mock.patch.object(rw, "Path", side_effect=lambda path: root / Path(path).relative_to("/")) as paths:
            paths.home.return_value = root
            with self.assertRaises(rw.WorkspaceError) as missing:
                rw.codex_model_transport()
            self.assertEqual(missing.exception.code, "CODEX_MODEL_GATEWAY_UNAVAILABLE")
            config = root / ".config/agent-toolchain/codex-responses.curl"
            config.parent.mkdir(parents=True)
            config.touch(mode=0o600)
            with rw.codex_model_transport() as scoped:
                self.assertTrue(scoped.is_socket())
            self.assertFalse(scoped.exists())
            config.chmod(0o644)
            with self.assertRaises(rw.WorkspaceError) as unsafe:
                rw.codex_model_transport()
            self.assertEqual(unsafe.exception.code, "CODEX_MODEL_GATEWAY_INVALID")
            broker = root / f"run/user/{rw.os.getuid()}/agent-toolchain/codex-responses.sock"
            broker.parent.mkdir(parents=True)
            with socket.socket(socket.AF_UNIX) as sock:
                sock.bind(str(broker))
                with rw.codex_model_transport() as selected:
                    self.assertEqual(selected, broker)

    def test_host_profile_streams_only_stateless_local_tool_requests(self):
        observed = []
        stream = b'data: {"type":"response.completed"}\n\n'

        class Upstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):  # noqa: N802
                received = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                observed.append((self.path, self.headers.get_all("X-Profile"), received))
                if received["input"] == []:
                    self.send_error(401, "private upstream detail")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("X-Private-Upstream", "fixture")
                if received.get("instructions") == "short-stream":
                    self.send_header("Content-Length", str(len(stream) + 1))
                self.end_headers()
                self.wfile.write(stream)

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cert, key = _generate_self_signed_cert(root, "localhost", "IP:127.0.0.1")
        with http.server.HTTPServer(("127.0.0.1", 0), Upstream) as server:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            config = root / "host.curl"
            config.write_text(f'url = "https://127.0.0.1:{server.server_port}/v1/responses"\n'
                              f'cacert = "{cert}"\nnoproxy = "*"\nheader = "X-Profile: host"\n')
            try:
                with codex_gateway.serve(config) as path:
                    def post(route, data):
                        with socket.socket(socket.AF_UNIX) as client:
                            client.settimeout(5)
                            client.connect(str(path))
                            conn = http.client.HTTPConnection("fixture")
                            conn.sock = client
                            conn.request("POST", route, json.dumps(data), {"X-Profile": "child"})
                            with conn.getresponse() as response:
                                self.assertIsNone(response.getheader("X-Private-Upstream"))
                                return response.status, response.read()

                    body = {
                        "model": "fixture", "stream": True, "store": True,
                        "tools": [{"type": "function", "name": "exec_command"}],
                        "input": [{"type": "function_call_output", "call_id": "step", "output": "ok"}],
                    }
                    self.assertEqual(post("/v1/responses", body), (200, stream))
                    self.assertEqual(post("/v1/models", body)[0], 403)
                    for extra in (
                        {"tools": [{"type": "namespace", "tools": [{"type": "web_search"}]}]},
                        {"input": [{"type": "item_reference", "id": "fixture"}]},
                        {"input": [{"role": "user", "content": [{"type": "input_file", "file_id": "fixture"}]}]},
                        {"previous_response_id": "fixture"},
                    ):
                        self.assertEqual(post("/v1/responses", body | extra)[0], 400)
                    self.assertEqual(observed, [("/v1/responses", ["host"], body | {"store": False})])
                    status, error = post("/v1/responses", body | {"input": []})
                    self.assertEqual(status, 401)
                    self.assertNotIn(b"private upstream detail", error)
                    with self.assertRaises(http.client.IncompleteRead):
                        post("/v1/responses", body | {"instructions": "short-stream"})
                self.assertFalse(path.exists())
            finally:
                server.shutdown()
                thread.join()
