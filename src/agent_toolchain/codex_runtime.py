"""Codex process entry point mounted read-only inside the research mount namespace."""

from __future__ import annotations

import json
import os
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import sys
import threading

MODEL = "gpt-6.2-astra"
EFFORT = "xhigh"
BROKER = "/run/codex-responses.sock"
CONNECT_BROKER = "/run/codex-connect.sock"


class ModelRelay(socketserver.BaseRequestHandler):
    """Forward namespace-local HTTP to the model socket mounted by the host."""

    def handle(self) -> None:
        with socket.socket(socket.AF_UNIX) as upstream:
            upstream.connect(self.server.unix_socket)
            peers = {self.request: upstream, upstream: self.request}
            while peers:
                ready, _, _ = select.select(list(peers), [], [])
                for reader in ready:
                    data = reader.recv(65536)
                    if data:
                        peers[reader].sendall(data)
                    else:
                        peers.pop(reader).shutdown(socket.SHUT_WR)


def hook() -> int:
    event = json.load(sys.stdin)
    if event["tool_input"].get("sandbox_permissions") == "require_escalated":
        print("The research workspace cannot grant host permissions.", file=sys.stderr)
        return 2
    return 0


def run(client: str, model: str, effort: str, prompt: list[str]) -> int:
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), ModelRelay) as relay:
        use_connect = Path(CONNECT_BROKER).is_socket()
        relay.unix_socket = CONNECT_BROKER if use_connect else BROKER
        relay.daemon_threads = True
        thread = threading.Thread(target=relay.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{relay.server_address[1]}"
        args = [
            client,
            "--no-daemon",
            "-a",
            "never",
            "-s",
            "workspace-write",
            "-m",
            model,
            "-c",
            f"model_reasoning_effort={json.dumps(effort)}",
            "-c",
            'web_search="disabled"',
            "-c",
            "features.image_generation=false",
            "-c",
            "features.multi_agent=false",
        ]
        env = None
        if use_connect:
            # The native provider authenticates inside TLS. The relay sees only CONNECT.
            env = os.environ | {"HTTPS_PROXY": url, "https_proxy": url}
            args.extend(["-c", 'cli_auth_credentials_store="file"'])
        else:
            args.extend([
                "-c", 'model_provider="research"',
                "-c", f'model_providers.research={{name="research",base_url="{url}/v1",'
                'wire_api="responses",requires_openai_auth=false,supports_websockets=false}',
            ])
        if prompt:
            args.extend(["exec", "--skip-git-repo-check", "--ephemeral", "--", *prompt])
        try:
            return subprocess.run(args, env=env, check=False).returncode
        finally:
            relay.shutdown()
            thread.join()


if __name__ == "__main__":
    if sys.argv[1:] == ["hook"]:
        raise SystemExit(hook())
    version = subprocess.check_output([sys.argv[1], "--version"], text=True).strip()
    if version != sys.argv[2]:
        sys.exit("Codex version differs from the version selected for research acceptance")
    raise SystemExit(run(sys.argv[1], sys.argv[3], sys.argv[4], sys.argv[5:]))
