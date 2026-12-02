from __future__ import annotations

from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_toolchain import agent_child as child


class ChildTests(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.temp) / "space 'quoted' $HOME %n"
        self.result = self.root / "agent-child/job.result"
        self.enterContext(
            mock.patch.dict(
                os.environ,
                {"XDG_STATE_HOME": str(self.root), "HTTPS_PROXY": "synthetic-proxy-value"},
            )
        )
        self.enterContext(
            mock.patch(
                "agent_toolchain.artifact_delivery._user_namespace_violation", return_value=None
            )
        )
        self.out = self.enterContext(redirect_stdout(io.StringIO()))

    def test_unit_keeps_arguments_and_forwards_environment_only_by_name(self):
        with mock.patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess([], 0)
        ) as run:
            self.assertEqual(
                child.main(["start", "job", "--cwd", self.temp, "--", "/bin/echo", "$HOME", "x y"]),
                0,
            )
        args = run.call_args.args[0]
        self.assertEqual(args[args.index("--") + 1 :], ["/bin/echo", "$HOME", "x y"])
        self.assertIn("--expand-environment=no", args)
        self.assertIn("--setenv=PATH", args)
        self.assertIn("--setenv=HTTPS_PROXY", args)
        self.assertNotIn("synthetic-proxy-value", str(args))
        self.assertIn(f"--working-directory={self.temp}", args)
        # Run the actual post-stop writer with simulated systemd substitutions.
        post = next(a.split("ExecStopPost=")[1] for a in args if "ExecStopPost=" in a)
        service_env = run.call_args.kwargs["env"]
        command = [
            service_env[arg[2:-1]] if arg.startswith("${") else arg for arg in shlex.split(post)
        ]
        env = dict(service_env, SERVICE_RESULT="exit-code", EXIT_CODE="exited", EXIT_STATUS="3")
        subprocess.run(command, env=env, check=True)
        self.assertEqual(self.result.read_text(), "result=exit-code code=exited status=3\n")
        self.assertEqual(self.result.stat().st_mode & 0o777, 0o600)

    def test_duplicate_start_preserves_prior_receipt(self):
        self.result.parent.mkdir(parents=True)
        self.result.write_text("prior")
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1)):
            self.assertEqual(child.main(["start", "job", "--", "/bin/true"]), 1)
        self.assertEqual(self.result.read_text(), "prior")

    def test_waiter_interruption_does_not_stop_unit_and_can_reattach(self):
        with mock.patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "active\n")
        ) as run:
            with (
                mock.patch.object(child.time, "sleep", side_effect=KeyboardInterrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                child.main(["wait", "job"])
            self.assertTrue(all("show" in entry.args[0] for entry in run.call_args_list))
        self.result.parent.mkdir(parents=True)
        self.result.write_text("result=exit-code code=exited status=3\n")
        states = [
            subprocess.CompletedProcess([], 0, "deactivating"),
            subprocess.CompletedProcess([], 4, ""),
        ]
        with (
            mock.patch.object(subprocess, "run", side_effect=states),
            mock.patch.object(child.time, "sleep") as sleep,
        ):
            self.assertEqual(child.main(["wait", "job"]), 0)
            sleep.assert_called_once()
        self.assertIn("status=3", self.out.getvalue())

    def test_status_logs_stop_and_missing_result(self):
        with mock.patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess([], 4, "")
        ) as run:
            self.assertEqual(child.main(["wait", "job"]), 1)
            self.assertEqual(child.main(["status", "job"]), 4)
            self.assertEqual(child.main(["logs", "job", "7"]), 4)
            self.assertEqual(run.call_args.args[0][-2:], ["-n", "7"])
            self.assertEqual(child.main(["stop", "job"]), 4)
            self.assertEqual(
                run.call_args.args[0], ["systemctl", "--user", "stop", "agent-child-job.service"]
            )
            with self.assertRaises(SystemExit):
                child.main(["start", "../escape", "--", "true"])

    def test_start_preserves_namespace_boundary(self):
        with (
            mock.patch(
                "agent_toolchain.artifact_delivery._user_namespace_violation",
                return_value="sandbox",
            ),
            mock.patch.object(subprocess, "run") as run,
        ):
            self.assertEqual(child.main(["start", "job", "--", "/bin/true"]), 1)
        run.assert_not_called()


@unittest.skipUnless(
    os.environ.get("AT_TEST_AGENT_CHILD_SYSTEMD") == "1", "requires a host systemd user manager"
)
class SystemdChildTests(unittest.TestCase):
    def test_observer_can_reattach_and_read_real_exit_status(self):
        name = "at-test-" + uuid.uuid4().hex
        launcher = str(Path(__file__).resolve().parents[1] / "agent-child")
        with tempfile.TemporaryDirectory(prefix="child test ") as td:
            env = dict(os.environ, XDG_STATE_HOME=td)

            def invoke(*args, timeout=15, check=True):
                return subprocess.run(
                    [launcher, *args],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=check,
                )

            fixture = "import sys,time; time.sleep(2); sys.exit(3 if sys.argv[1] == chr(36)+'PATH' else 8)"
            invoke("start", name, "--cwd", td, "--", sys.executable, "-c", fixture, "$PATH")
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    invoke("wait", name, timeout=0.3)
                self.assertEqual(invoke("status", name).returncode, 0)
                self.assertIn("result=exit-code code=exited status=3", invoke("wait", name).stdout)
                self.assertIn("status=3", invoke("status", name).stdout)
                invoke("logs", name, "5")
            finally:
                invoke("stop", name, check=False)
