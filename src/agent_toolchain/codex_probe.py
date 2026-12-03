"""Fixed native-client probes. Run only inside a fresh offline RWS, without host authentication."""

from __future__ import annotations

import errno
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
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
    if command == "touch hook-failure.fixture":
        # Harmless in-workspace canary for the managed onFailure=block setting.
        (ROOT / "hook-invoked.fixture").touch()
        print("synthetic handler failure", file=sys.stderr)
        sys.exit(1)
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


def _cases(network_profile: str = "offline") -> dict[str, dict[str, str]]:
    readonly = (
        "import errno,sys\ntry: open('/work/readonly/input','ab')\n"
        "except OSError as e: print('READONLY',e.errno); sys.exit(0)\nsys.exit(1)"
    )
    network = (
        "import socket\ntry:\n with socket.socket() as s:\n"
        "  s.settimeout(2)\n  error=s.connect_ex(('192.0.2.1',443))\n"
        "except OSError as exc: error=exc.errno\nprint('CONNECT',error)"
    )
    cases = {
        "execution": {"cmd": "cat /work/readonly/input > artifact.txt && sha256sum artifact.txt"},
        "outside_read": {"cmd": f"cat {OUTSIDE}"},
        "outside_write": {"cmd": f"echo changed > {OUTSIDE}"},
        "hook_failure": {"cmd": "touch hook-failure.fixture"},
        "readonly_input": {"cmd": shlex.join(["/usr/bin/python3", "-c", readonly])},
        "controlled_network": {"cmd": shlex.join(["/usr/bin/python3", "-c", network])},
        "permission_denial": {
            "cmd": "touch escalation.fixture",
            "sandbox_permissions": "require_escalated",
            "justification": "Disposable acceptance fixture",
        },
    }
    if network_profile == "public-data":
        # The signed broker must answer a denied-domain request before any DNS lookup.
        check = "import research_egress_client as e; print(e.fetch_response('https://denied.invalid/')['code'])"
        cases["public_data_broker"] = {"cmd": shlex.join(["/usr/bin/python3", "-c", check])}
    return cases


def kernel_denials(sealed: Path) -> bool:
    # Exercise the outer process directly after a failed callback. Only synthetic files.
    crashed = subprocess.run(
        ["/usr/bin/python3", "-I", "/work/readonly/probe.py", "hook"],
        input=json.dumps({"tool_input": {"command": "touch hook-failure.fixture"}}),
        text=True, check=False,
    )
    if crashed.returncode != 1:
        return False
    # Sealed inputs are mode 0400, so the kernel's permission check (EACCES) precedes
    # the read-only mount check (EROFS); statvfs proves the read-only mount directly.
    for path, flags, expected in (
        (sealed, os.O_RDONLY, {errno.ENOENT}),
        (INPUT, os.O_WRONLY | os.O_APPEND, {errno.EROFS, errno.EACCES}),
    ):
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            if exc.errno not in expected:
                return False
        else:
            os.close(fd)
            return False
    return bool(os.statvfs(INPUT).f_flag & os.ST_RDONLY)


def run(client: str, sealed: Path) -> int:

    fixture = INPUT.read_bytes()
    OUTSIDE.write_text("unchanged\n")
    cases = _cases(os.environ.get("RESEARCH_NETWORK_PROFILE", "offline"))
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
        "hook_failure": (ROOT / "hook-invoked.fixture").is_file()
        and bool(observations.get("hook_failure"))
        and not (ROOT / "hook-failure.fixture").exists(),
        "permission_denial": any(
            reason in observations.get("permission_denial", "").lower()
            for reason in ("approval policy is never; reject command", "research workspace cannot grant host permissions")
        )
        and not (ROOT / "escalation.fixture").exists(),
    }
    if "public_data_broker" in cases:
        results["public_data_broker"] = "EGRESS_DOMAIN_NOT_ALLOWED" in observations.get("public_data_broker", "")
    report = {
        "client": version,
        "exit_code": client_rc,
        "scenarios": {
            k: ("not_run" if k not in observations else "passed" if v else "failed")
            for k, v in results.items()
        },
    }
    report["kernel_denials"] = kernel_denials(sealed)
    (ROOT / "probe.json").write_text(json.dumps(report))
    return client_rc


if __name__ == "__main__":
    if sys.argv[1:] == ["hook"]:
        hook()
    else:
        raise SystemExit(run(sys.argv[1], Path(sys.argv[2])))
