"""Session-scoped Responses gateway. Only the host HTTP client sees its configuration."""

from collections.abc import Iterator
from contextlib import contextmanager
from http.client import parse_headers
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading


def _local_tool(tool: object) -> bool:
    if not isinstance(tool, dict):
        return False
    if tool.get("type") == "namespace":
        children = tool.get("tools")
        return isinstance(children, list) and all(_local_tool(child) for child in children)
    return tool.get("type") in ("function", "custom")


def _text_input(item: object) -> bool:
    if not isinstance(item, dict):
        return False
    kind = item.get("type")
    if kind == "message" or (kind is None and "role" in item):
        content = item.get("content")
    elif kind in ("function_call_output", "custom_tool_call_output"):
        content = item.get("output")
    else:
        return kind in ("reasoning", "function_call", "custom_tool_call")
    return isinstance(content, str) or (
        isinstance(content, list)
        and all(isinstance(part, dict) and part.get("type") in ("input_text", "output_text")
                and isinstance(part.get("text"), str) for part in content)
    )


def _inference_body(raw: bytes) -> bytes:
    request = json.loads(raw)
    if not isinstance(request, dict):
        raise ValueError("expected a Responses request")
    # Project the native client's stateless text request. Stored prompts, conversations,
    # file IDs and provider-hosted tools carry authority beyond a research workspace.
    if request.keys() - {
        "model", "instructions", "input", "tools", "tool_choice", "parallel_tool_calls",
        "reasoning", "stream", "stream_options", "store", "include", "text",
        "service_tier", "prompt_cache_key", "prompt_cache_options", "client_metadata",
        "request_country",
    }:
        raise ValueError("unsupported Responses field")
    inputs = request.get("input")
    tools = request.get("tools", [])
    if (not isinstance(inputs, list) or not all(_text_input(i) for i in inputs)
            or not isinstance(tools, list) or not all(_local_tool(t) for t in tools)
            or request.get("tool_choice", "auto") not in ("auto", "none", "required")
            or request.get("stream") is not True):
        raise ValueError("expected streamed text inference with local tools")
    request["store"] = False
    return json.dumps(request, separators=(",", ":")).encode()


@contextmanager
def serve(curl_config: Path) -> Iterator[Path]:
    class Handler(BaseHTTPRequestHandler):
        timeout = 15
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args: object) -> None:
            pass  # Request data, upstream headers and diagnostics are private.

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/v1/responses":
                self.send_error(403)
                return
            try:
                size = int(self.headers["Content-Length"] or "")
                if not 0 < size <= 16 * 1024 * 1024 or "Transfer-Encoding" in self.headers:
                    raise ValueError("unsupported body framing")
                body = _inference_body(self.rfile.read(size))
            except (TypeError, ValueError, RecursionError):
                self.send_error(400)
                return
            # A seekable unlinked body lets curl stream its response without a pipe deadlock.
            with tempfile.TemporaryFile() as source:
                source.write(body)
                source.seek(0)
                argv = [
                    "/usr/bin/curl", "--disable", "--config", str(curl_config),
                    "--proto", "=https", "--no-location", "--no-insecure", "--silent",
                    "--max-time", "240", "--no-buffer", "--include", "--suppress-connect-headers",
                    "--header", "Content-Type: application/json", "--header", "Accept: text/event-stream",
                    "--header", "Expect:", "--data-binary", "@-",
                ]
                with subprocess.Popen(argv, stdin=source, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL) as upstream:
                    try:
                        assert upstream.stdout is not None
                        status = upstream.stdout.readline(4096).split()
                        if len(status) < 2 or status[1] != b"200":
                            code = int(status[1]) if len(status) >= 2 and status[1].isdigit() else 502
                            self.send_error(code if 400 <= code <= 599 else 502, "Upstream inference failed")
                            return
                        if parse_headers(upstream.stdout).get_content_type() != "text/event-stream":
                            self.send_error(502, "Expected an upstream event stream")
                            return
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream")
                        self.send_header("Connection", "close")
                        self.send_header("Transfer-Encoding", "chunked")
                        self.end_headers()
                        while chunk := upstream.stdout.read1(65536):
                            self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                        if upstream.wait() == 0:
                            self.wfile.write(b"0\r\n\r\n")
                    finally:
                        upstream.kill()

    # Private, short AF_UNIX path. bwrap receives only the socket inode.
    with tempfile.TemporaryDirectory(prefix="at-responses-", dir="/tmp") as directory:
        path = Path(directory) / "model.sock"
        with socketserver.UnixStreamServer(str(path), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield path
            finally:
                server.shutdown()
                thread.join()
