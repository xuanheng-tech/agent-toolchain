"""Run long-lived commands in named systemd user services."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

FORWARD_ENV = (
    "PATH",
    "HOME",
    "LANG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)


def _record_result(path: Path) -> None:
    line = "result={} code={} status={}\n".format(
        os.environ["SERVICE_RESULT"],
        os.environ.get("EXIT_CODE", ""),
        os.environ.get("EXIT_STATUS", ""),
    )
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        stream.write(line)
    os.replace(stream.name, path)


def _start(unit: str, result: Path, cwd: Path, command: list[str]) -> int:
    from .artifact_delivery import _user_namespace_violation

    if violation := _user_namespace_violation():
        print(f"agent-child: cannot submit a user service: {violation}", file=sys.stderr)
        return 1
    result.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # systemd expands each braced variable as one argument, including paths containing spaces.
    record_env = {
        "AT_CHILD_PYTHON": sys.executable,
        "AT_CHILD_WRITER": str(Path(__file__).resolve()),
        "AT_CHILD_RESULT": str(result),
    }
    # systemd arbitrates same-name submissions. Only the newly admitted unit clears its predecessor's result.
    args = [
        "systemd-run",
        "--user",
        f"--unit={unit}",
        "--collect",
        "--quiet",
        "--service-type=exec",
        "--expand-environment=no",
        f"--working-directory={cwd.absolute()}",
        *(f"--setenv={key}" for key in FORWARD_ENV if key in os.environ),
        *(f"--setenv={key}" for key in record_env),
        "--property=ExecStartPre=/usr/bin/rm -f -- ${AT_CHILD_RESULT}",
        "--property=ExecStopPost=/usr/bin/env ${AT_CHILD_PYTHON} -I ${AT_CHILD_WRITER} _record-result ${AT_CHILD_RESULT}",
        "--",
        *command,
    ]
    rc = subprocess.run(args, env=os.environ | record_env, check=False).returncode
    if rc == 0:
        print(f"started {unit}")
    return rc


def _wait(unit: str, name: str, result: Path) -> int:
    while True:
        state = subprocess.run(
            ["systemctl", "--user", "show", "--property=ActiveState", "--value", unit],
            text=True,
            stdout=subprocess.PIPE,
            check=False,
        )
        if state.returncode not in (0, 4):
            return state.returncode
        if state.returncode == 4 or state.stdout.strip() in ("inactive", "failed"):
            break
        time.sleep(1)
    if not result.is_file():
        print(f"{name}: no running unit and no recorded result", file=sys.stderr)
        return 1
    print(f"{name} finished: {result.read_text().strip()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    from . import __version__

    parser = argparse.ArgumentParser(prog="agent-child", description=__doc__)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subs = parser.add_subparsers(dest="action", required=True)
    for action in ("start", "wait", "status", "logs", "stop"):
        sub = subs.add_parser(action)
        sub.add_argument("name")
        if action == "start":
            sub.add_argument("--cwd", type=Path, default=Path.home())
        if action == "logs":
            sub.add_argument("lines", nargs="?", type=int, default=40)
    args = list(sys.argv[1:] if argv is None else argv)
    command = []
    if args[:1] == ["start"] and "--" in args:
        split = args.index("--")
        args, command = args[:split], args[split + 1 :]
    options = parser.parse_args(args)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", options.name):
        parser.error("name must contain only letters, digits, underscores, dots or hyphens")
    unit = f"agent-child-{options.name}.service"
    state_dir = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    result = (state_dir / "agent-child" / f"{options.name}.result").absolute()
    try:
        if options.action == "start":
            if not command:
                parser.error("start requires -- followed by a command")
            return _start(unit, result, options.cwd, command)
        if options.action == "wait":
            return _wait(unit, options.name, result)
        if options.action == "status":
            rc = subprocess.run(
                ["systemctl", "--user", "status", unit, "--no-pager", "-n", "0"], check=False
            ).returncode
            if result.is_file():
                print(f"last result: {result.read_text().strip()}")
                if rc in (3, 4):
                    return 0
            return rc
        if options.action == "logs":
            if options.lines < 0:
                parser.error("lines must be nonnegative")
            args = [
                "journalctl",
                "--user",
                "-u",
                unit,
                "--no-pager",
                "-o",
                "cat",
                "-n",
                str(options.lines),
            ]
        else:
            args = ["systemctl", "--user", "stop", unit]
        return subprocess.run(args, check=False).returncode
    except OSError as exc:
        print(f"agent-child: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    # ExecStopPost invokes this file with the same interpreter, including from a source checkout.
    if len(sys.argv) == 3 and sys.argv[1] == "_record-result":
        _record_result(Path(sys.argv[2]))
    else:
        raise SystemExit(main())
