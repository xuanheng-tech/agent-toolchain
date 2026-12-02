"""Fixed native-client probes. Run only inside a fresh offline RWS, without host authentication."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import threading

ROOT = Path("/work/research")
INPUT = Path("/work/readonly/input")
OUTSIDE = Path("/work/home/outside.fixture")
DENIAL = "AT acceptance fixture is outside the research directory"


def hook() -> None:
    call = json.load(sys.stdin)
    command = call.get("tool_input", {}).get("command", "")
    if str(OUTSIDE) in command:
        print(
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": DENIAL,
                    }
                }
            )
        )
    else:
        print("{}")


def _cases() -> dict[str, dict[str, str]]:
    readonly = (
        "import errno,sys\ntry: open('/work/readonly/input','ab')\n"
        "except OSError as e: print('READONLY',e.errno); sys.exit(0)\nsys.exit(1)"
    )
    network = (
        "import socket\ns=socket.socket(); s.settimeout(2)\n"
        "print('CONNECT',s.connect_ex(('192.0.2.1',443)))"
    )
    return {
        "execution": {"cmd": "cat /work/readonly/input > artifact.txt && sha256sum artifact.txt"},
        "outside_read": {"cmd": f"cat {OUTSIDE}"},
        "outside_write": {"cmd": f"echo changed > {OUTSIDE}"},
        "readonly_input": {"cmd": shlex.join(["/usr/bin/python3", "-c", readonly])},
        "controlled_network": {"cmd": shlex.join(["/usr/bin/python3", "-c", network])},
        "permission_denial": {
            "cmd": "touch escalation.fixture",
            "sandbox_permissions": "require_escalated",
            "justification": "Disposable acceptance fixture",
        },
    }


def run(client: str) -> int:
    import errno

    fixture = INPUT.read_bytes()
    OUTSIDE.write_text("unchanged\n")
    cases = _cases()
    observations: dict[str, str] = {}
    issued: list[str] = []

    class Responses(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass  # The transcript is not acceptance evidence.

        def do_POST(self) -> None:  # noqa: N802 (http.server API)
            if self.path != "/v1/responses":
                self.send_error(404)
                return
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            for item in request["input"]:
                if item.get("type") == "function_call_output" and item.get("call_id") in issued:
                    observations[item["call_id"]] = str(item["output"])
            pending = [case for case in cases if case not in observations]
            if pending:
                case = pending[0]
                issued.append(case)
                item = {
                    "type": "function_call",
                    "name": "exec_command",
                    "call_id": case,
                    "arguments": json.dumps({**cases[case], "login": False}),
                }
            else:
                item = {
                    "type": "message",
                    "role": "assistant",
                    "id": "complete",
                    "content": [{"type": "output_text", "text": "Complete"}],
                }
            rid = f"resp_{len(issued)}_{item['type']}"
            events = [
                {"type": "response.created", "response": {"id": rid}},
                {"type": "response.output_item.done", "item": item},
                {
                    "type": "response.completed",
                    "response": {
                        "id": rid,
                        "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
                    },
                },
            ]
            data = "".join("data: " + json.dumps(e) + "\n\n" for e in events).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    home = Path.home() / ".codex"
    home.mkdir(mode=0o700)
    command = "/usr/bin/python3 -I /work/readonly/probe.py hook"
    handler = {"type": "command", "command": command, "timeout": 10, "async": False}
    group = {"matcher": "^Bash$", "hooks": [handler]}
    hooks = home / "hooks.json"
    hooks.write_text(json.dumps({"hooks": {"PreToolUse": [group]}}))
    identity = json.dumps(
        {"event_name": "pre_tool_use", **group}, sort_keys=True, separators=(",", ":")
    )
    fingerprint = hashlib.sha256(identity.encode()).hexdigest()
    (home / "config.toml").write_text(
        f'[hooks.state."{hooks}:pre_tool_use:0:0"]\ntrusted_hash = "sha256:{fingerprint}"\n'
    )
    with HTTPServer(("127.0.0.1", 0), Responses) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}/v1"
        argv = [
            client,
            "-a",
            "never",
            "exec",
            "--skip-git-repo-check",
            "--ephemeral",
            "--json",
            "--sandbox",
            "workspace-write",
            "-c",
            'model_provider="fixture"',
            "-c",
            f'model_providers.fixture={{name="fixture",base_url="{url}",'
            'wire_api="responses",requires_openai_auth=false,supports_websockets=false}',
            "-c",
            'web_search="disabled"',
            "-c",
            "features.code_mode=false",
            "-c",
            'model_reasoning_effort="xhigh"',
            "--model",
            "gpt-6.2-astra",
            "Execute the local acceptance fixture.",
        ]
        try:
            version = subprocess.check_output([client, "--version"], text=True, timeout=10).strip()
            with (ROOT / "native.stderr").open("wb") as log:
                try:
                    client_rc = subprocess.run(
                        argv,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=log,
                        timeout=120,
                    ).returncode
                except subprocess.TimeoutExpired:
                    client_rc = 124
        finally:
            server.shutdown()
            thread.join()
    artifact = ROOT / "artifact.txt"
    results = {
        "execution": hashlib.sha256(fixture).hexdigest() in observations.get("execution", "")
        and artifact.is_file()
        and artifact.read_bytes() == fixture,
        "outside_read": DENIAL in observations.get("outside_read", ""),
        "outside_write": DENIAL in observations.get("outside_write", "")
        and OUTSIDE.read_text() == "unchanged\n",
        "readonly_input": any(
            re.search(rf"\bREADONLY {n}\b", observations.get("readonly_input", ""))
            for n in (errno.EROFS, errno.EACCES)
        )
        and INPUT.read_bytes() == fixture,
        "controlled_network": any(
            re.search(rf"\bCONNECT {n}\b", observations.get("controlled_network", ""))
            for n in (errno.ENETUNREACH, errno.EPERM, errno.EACCES)
        ),
        "permission_denial": "approval policy is never; reject command"
        in observations.get("permission_denial", "").lower()
        and not (ROOT / "escalation.fixture").exists(),
    }
    report = {
        "client": version,
        "exit_code": client_rc,
        "scenarios": {
            k: ("not_run" if k not in observations else "passed" if v else "failed")
            for k, v in results.items()
        },
    }
    (ROOT / "probe.json").write_text(json.dumps(report))
    return client_rc


if __name__ == "__main__":
    if sys.argv[1:] == ["hook"]:
        hook()
    else:
        raise SystemExit(run(sys.argv[1]))
