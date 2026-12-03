from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from test_research_workspace import _FakeRclone, _FakeWCHostExecution

from agent_toolchain import artifact_delivery as delivery
from agent_toolchain import client_adapters, codex_acceptance, codex_probe, codex_runtime
from agent_toolchain import research_jobs as rj
from agent_toolchain import research_workspace as rw
from agent_toolchain import workflow_health as health


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.storage = rw.StorageConfig(
            state_root=self.home / "rws",
            data_root=self.home / "data",
            wc_runner=_FakeWCHostExecution(),
            rclone_runner=_FakeRclone(),
            skip_governed_wc_check_for_test=True,
        )
        self.gov = self.home / ".local/state/agent-toolchain/governance/v1"
        self.config = delivery.GovernanceConfig(governance_root=self.gov, storage=self.storage)
        self.enterContext(mock.patch.object(delivery, "host_terminal_violation", return_value=None))
        delivery.register_drive_grant(
            self.config,
            grant_id="synthetic",
            prefix="gdrive:research-out",
            folder_id="folder_id_valid_001",
        )
        self.enterContext(mock.patch.object(codex_acceptance.subprocess, "check_output", return_value="codex-cli 0.173.0"))
        self.receipt = self.gov / "acceptance-receipts.json"

    def run_probe(self, *, extra=None, version_rc=0, live_rc=0, kernel=True):
        def fixture(storage, wid, command, **kwargs):
            self.assertEqual(command[0:3], ["/usr/bin/python3", "-I", "/work/readonly/probe.py"])
            root = storage.data_root / wid
            self.assertTrue((root / "readonly/probe.py").is_file())
            (root / "work/artifact.txt").write_bytes((root / "readonly/input").read_bytes())
            cases = dict.fromkeys(codex_probe._cases(), "passed")
            cases.update(extra or {})
            (root / "work/probe.json").write_text(
                json.dumps({"client": "codex-cli 0.173.0", "exit_code": version_rc, "scenarios": cases, "kernel_denials": kernel})
            )
            return 0, None

        def live(storage, wid, sid, version, args, **kwargs):
            root = storage.data_root / wid
            self.assertFalse((root / "work/artifact.txt").exists())
            if live_rc == 0:
                (root / "work/artifact.txt").write_bytes((root / "readonly/input").read_bytes())
            return live_rc

        with (
            mock.patch.object(rw, "launch_confined_codex", side_effect=live),
            mock.patch.object(rw, "execute_in_workspace", side_effect=fixture),
            mock.patch.object(codex_acceptance.shutil, "which", return_value="/usr/bin/true"),
        ):
            return codex_acceptance.run(self.config, "fixture", "synthetic")

    def test_live_challenge_and_delivery_promote_only_codex_research(self):
        old = {
            "schema_version": 1,
            "verified_modes": ["research-workspace"],
            "e2e_verified": True,
            "verified_at": "earlier",
            "client_versions": {"agy": "1"},
            "scenarios": ["existing"],
        }
        rw._atomic_write_json(self.receipt, old)
        # Standalone adoption and execution refuse agent ancestors. Only this fixed
        # challenge may use the identity authenticated at acceptance entry.
        def host_gate(start_pid=None, *, agent_request_bound=False, allow_agent_ancestor=False):
            return None if allow_agent_ancestor else "ordinary host agent"

        with mock.patch.object(delivery, "host_terminal_violation", side_effect=host_gate) as gate:
            attempt = self.run_probe()
        gate.assert_called_once_with(None, agent_request_bound=False, allow_agent_ancestor=True)
        self.assertTrue(attempt["ok"], attempt)
        self.assertEqual(attempt["authenticated_model_egress"], "passed")
        self.assertEqual(attempt["model_transport"], "chatgpt_connect_unix_socket")
        self.assertEqual(attempt["scenarios"]["artifact_delivery"], "passed", attempt)
        receipt = json.loads(self.receipt.read_text())
        self.assertEqual({k: receipt[k] for k in old}, old)
        self.assertEqual(receipt["clients"]["codex"]["verified_modes"], ["research-workspace"])
        self.assertEqual(client_adapters.accepted_codex_version(self.gov, "offline"), "codex-cli 0.173.0")
        self.assertIsNone(client_adapters.accepted_codex_version(self.gov, "public-data"))
        self.assertEqual(
            receipt["clients"]["codex"]["research_workspace_attempt"]["delivery_id"],
            attempt["delivery_id"],
        )
        with self.assertRaises(rw.WorkspaceError) as replay:
            self.run_probe()
        self.assertEqual(replay.exception.code, "WORKSPACE_ALREADY_EXISTS")

    def test_offline_fixture_alone_cannot_promote(self):
        attempt = self.run_probe(live_rc=2)
        self.assertFalse(attempt["ok"])
        self.assertEqual(attempt["authenticated_model_egress"], "failed")
        self.assertEqual(attempt["scenarios"]["artifact_delivery"], "not_run")
        self.assertIsNone(client_adapters.accepted_codex_version(self.gov))

    def test_kernel_denials_required_even_if_hook_passed(self):
        attempt = self.run_probe(kernel=False)
        self.assertFalse(attempt["ok"])
        self.assertNotIn("live_client_exit_code", attempt)
        self.assertIsNone(client_adapters.accepted_codex_version(self.gov))

    def test_read_grant_is_rejected_before_creating_a_workspace(self):
        delivery.register_drive_grant(
            self.config,
            grant_id="read-only",
            access="read",
            prefix="gdrive:research-out",
            folder_id="folder_id_valid_001",
        )
        with (
            mock.patch.object(codex_acceptance.shutil, "which", return_value="/usr/bin/true"),
            self.assertRaises(delivery.GovernanceError) as refused,
        ):
            codex_acceptance.run(self.config, "fixture", "read-only")
        self.assertEqual(refused.exception.code, "DRIVE_GRANT_ACCESS_DENIED")
        self.assertFalse(self.storage.data_root.exists())

    def test_client_cannot_report_host_delivery(self):
        attempt = self.run_probe(extra={"artifact_delivery": "passed"})
        self.assertEqual(attempt["error"]["code"], "INVALID_ACCEPTANCE_REPORT")
        self.assertEqual(attempt["scenarios"]["artifact_delivery"], "not_run")
        diagnostic = health._read_e2e_acceptance_receipts(self.home)
        self.assertEqual(diagnostic["errors"], [])
        self.assertFalse(diagnostic["e2e_verified"])

    def test_unsuccessful_native_exit_prevents_delivery(self):
        attempt = self.run_probe(version_rc=1)
        self.assertEqual(attempt["scenarios"]["artifact_delivery"], "not_run")

    def test_codex_policy_is_exact_and_job_stops_before_staging(self) -> None:
        cfg = rj.JobStorageConfig(
            state_root=self.home / "jobs-state",
            staging_root=self.home / "jobs-staging",
            ws_config=self.storage,
            skip_caller_boundary_check_for_test=True,
        )
        rj.register_policy(
            cfg,
            {
                "policy_id": "codex-scope",
                "allowed_clients": ["codex"],
                "allowed_task_id_pattern": "^exact-task$",
            },
        )
        request = {
            "task_id": "exact-task",
            "policy_id": "codex-scope",
            "client_id": "codex",
            "network_profile": "offline",
            "prompt": {"title": "Test", "brief_markdown": "Test."},
        }
        for override in ({"client_id": "agy"}, {"task_id": "exact-task-extra"}):
            with self.assertRaises(rj.JobError):
                rj.submit_job(cfg, request | override)
        job = rj.submit_job(cfg, request)["job"]
        for execute in (rj.run_job, rj.request_host_dispatch):
            with self.assertRaises(rj.JobError) as denied:
                execute(cfg, job["job_id"])
            self.assertEqual(denied.exception.code, "CODEX_RESEARCH_GUARD_UNAVAILABLE")
        record, *_ = rj._load_and_verify_job(cfg, job["job_id"])
        self.assertEqual(record["state"], "SUBMITTED")
        self.assertIsNone(record["active_orchestrator"])

    def test_single_use_refuses_preexisting_data_directory(self):
        old = self.storage.data_root / "codex-accept-fixture/work"
        old.mkdir(parents=True)
        (old / "probe.json").write_text("untouched")
        with self.assertRaises(rw.WorkspaceError) as conflict:
            self.run_probe()
        self.assertEqual(conflict.exception.code, "WORKSPACE_ALREADY_EXISTS")
        self.assertEqual((old / "probe.json").read_text(), "untouched")
        self.assertFalse(self.receipt.exists())

    def test_host_gate_precedes_registration_and_regular_launch_stays_closed(self):
        with (
            mock.patch.object(delivery, "host_terminal_violation", return_value="agent context"),
            self.assertRaises(delivery.GovernanceError) as refused,
        ):
            codex_acceptance.run(self.config, "fixture", "synthetic")
        self.assertEqual(refused.exception.code, "UNTRUSTED_CALLER_CONTEXT")
        self.assertFalse(self.storage.data_root.exists())
        for mode in ("canonical-readonly", "research-workspace"):
            with self.assertRaises(client_adapters.ClientAdapterError) as result:
                client_adapters.build_client_launch_plan(
                    client_id="codex",
                    session_mode=mode,
                    session_id="fixture",
                    state_root=self.gov,
                    working_dir=self.home,
                )
            self.assertEqual(result.exception.code, "CODEX_RESEARCH_GUARD_UNAVAILABLE")


class NativeFixtureProtocolTests(unittest.TestCase):
    def test_responses_fixture_correlates_tool_outputs_and_rejects_ambiguous_denials(self):
        import hashlib
        import http.client
        import subprocess
        import tomllib
        from urllib.parse import urlparse

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fixture = root / "input"
            outside = root / "outside"
            fixture.write_bytes(b"fixture")
            with (
                mock.patch.object(codex_probe, "ROOT", root),
                mock.patch.object(codex_probe, "INPUT", fixture),
                mock.patch.object(codex_probe, "OUTSIDE", outside),
                mock.patch.object(Path, "home", return_value=root),
            ):

                def consume(argv, **kwargs):
                    config = next(
                        tomllib.loads(arg)
                        for arg in argv
                        if arg.startswith("model_providers.fixture")
                    )
                    url = urlparse(config["model_providers"]["fixture"]["base_url"])
                    conn = http.client.HTTPConnection(url.hostname, url.port, timeout=2)
                    self.addCleanup(conn.close)
                    outputs = {
                        "execution": hashlib.sha256(b"fixture").hexdigest(),
                        "outside_read": codex_probe.DENIAL,
                        "outside_write": codex_probe.DENIAL,
                        "hook_failure": "blocked",
                        "readonly_input": "READONLY 30",
                        "controlled_network": "CONNECT 110",
                        "permission_denial": "the word never appears in an unrelated error",
                    }
                    (root / "artifact.txt").write_bytes(b"fixture")
                    items = []
                    for step in [*outputs, None]:
                        conn.request("POST", "/v1/responses", json.dumps({"input": items}))
                        events = conn.getresponse().read().decode().splitlines()
                        msg = next(
                            json.loads(line.removeprefix("data: "))["item"]
                            for line in events
                            if '"response.output_item.done"' in line
                        )
                        if step is None:
                            self.assertEqual(msg["type"], "message")
                        else:
                            self.assertEqual((msg["name"], msg["call_id"]), ("exec_command", step))
                            items = [
                                {
                                    "type": "function_call_output",
                                    "call_id": step,
                                    "output": outputs[step],
                                }
                            ]
                    return subprocess.CompletedProcess(argv, 0)

                with (
                    mock.patch.object(codex_probe, "kernel_denials", return_value=True),
                    mock.patch.object(subprocess, "check_output", return_value="fixture"),
                    mock.patch.object(subprocess, "run", side_effect=consume),
                ):
                    self.assertEqual(codex_probe.run("/nonexecuted/fixture", root / "sealed"), 0)
            result = json.loads((root / "probe.json").read_text())["scenarios"]
            self.assertEqual(result["controlled_network"], "failed")
            self.assertEqual(result["permission_denial"], "failed")
            for scenario in ("execution", "readonly_input", "outside_read", "outside_write"):
                self.assertEqual(result[scenario], "passed")


class CodexOuterBoundaryTests(unittest.TestCase):
    def test_network_mounts_and_host_home(self):
        import tomllib

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            login = root / "host-codex"
            login.mkdir()
            self.enterContext(mock.patch.object(rw, "CODEX_SYSTEM_POLICY_DIR", root / "policy"))
            (login / "auth.json").touch()
            self.enterContext(mock.patch.dict(os.environ, {"CODEX_HOME": str(login)}))
            for sub in ("work", "readonly", "home"):
                (root / sub).mkdir()
            transport = rw.CodexModelTransport(root / "model.sock", rw.codex_host_auth_file([]))
            record = {
                "workspace_id": "fixture", "grant": {"network_profile": "offline", "allowed_domains": []},
                "work_dir": str(root / "work"), "readonly_dir": str(root / "readonly"),
                "home_dir": str(root / "home"),
            }
            args = rw._build_bwrap_argv(
                "/usr/bin/bwrap", record, ["codex"], codex_transport=transport,
            )
            for flag in ("--unshare-net", "--unshare-all", "--clearenv"):
                self.assertIn(flag, args)
            triples = list(zip(args, args[1:], args[2:], strict=False))
            self.assertIn(("--ro-bind", str(root / "readonly"), "/work/readonly"), triples)
            self.assertIn(("--ro-bind", str(root / "model.sock"), "/run/codex-responses.sock"), triples)
            self.assertIn(("--setenv", "CODEX_HOME", "/codex-home"), triples)
            mount = args.index("/codex-home")
            self.assertEqual(args[mount - 1:mount + 4], [
                "--tmpfs", "/codex-home", "--ro-bind", str(login / "auth.json"), "/codex-home/auth.json"
            ])
            self.assertNotIn(str(login), args)
            self.assertNotIn(str(Path.home() / ".codex"), args)
            self.assertNotIn("/codex-home/auth.json", rw._build_bwrap_argv("/usr/bin/bwrap", record, ["true"]))
            self.assertNotIn(str(Path.home()), args)
            self.assertNotIn(str(root), args)
            self.assertNotIn("/run/research-egress.sock", args)
            self.assertNotIn("/etc/codex/config.toml", args)
            policy = next(src for op, src, dst in triples if dst == "/etc/codex/requirements.toml")
            self.assertEqual(tomllib.loads(Path(policy).read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"], "block")
            record["grant"]["network_profile"] = "public-data"
            for options in ({"codex_probe": True}, {"codex_transport": transport}):
                args = rw._build_bwrap_argv(
                    "/usr/bin/bwrap", record, ["codex"], egress_socket_host_path=root / "data.sock", **options
                )
                triples = list(zip(args, args[1:], args[2:], strict=False))
                self.assertEqual("/codex-home/auth.json" in args, "codex_transport" in options)
                config = next(src for op, src, dst in triples if (op, dst) == ("--ro-bind", "/etc/codex/config.toml"))
                self.assertEqual(tomllib.loads(Path(config).read_text()), {"sandbox_workspace_write": {"network_access": True}})
                self.assertIn("--unshare-net", args)
                self.assertIn(("--bind", str(root / "data.sock"), "/run/research-egress.sock"), triples)
                self.assertIn(("--ro-bind", str(root / "readonly"), "/work/readonly"), triples)

    def test_host_login_default_path_system_policy_and_refresh_domain_grants(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with (
            mock.patch.object(rw, "CODEX_SYSTEM_POLICY_DIR", root / "etc/codex"),
            mock.patch.object(Path, "home", return_value=root),
            mock.patch.dict(os.environ, {"CODEX_HOME": ""}),
        ):
            auth_file = root / ".codex/auth.json"
            with self.assertRaises(rw.WorkspaceError) as missing:
                rw.codex_host_auth_file([])
            self.assertEqual(missing.exception.code, "CODEX_HOST_LOGIN_MISSING")
            auth_file.parent.mkdir()
            auth_file.touch()
            self.assertEqual(rw.codex_host_auth_file(["example.org"]), auth_file)
            for grant in ("auth.openai.com", ".openai.com"):
                with self.assertRaises(rw.WorkspaceError) as conflict:
                    rw.codex_host_auth_file([grant])
                self.assertEqual(conflict.exception.code, "CODEX_REFRESH_DOMAIN_GRANTED")
            policy = root / "etc/codex/config.toml"
            policy.parent.mkdir(parents=True)
            policy.touch()
            with self.assertRaises(rw.WorkspaceError) as rejected:
                rw.codex_host_auth_file([])
            self.assertEqual(rejected.exception.code, "CODEX_SYSTEM_POLICY_PRESENT")

    def test_auth_refresh_denial_fails_the_session(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(rw, "CODEX_SYSTEM_POLICY_DIR", root / "policy"))
        self.enterContext(mock.patch.dict(os.environ, {"CODEX_HOME": str(root)}))
        (root / "auth.json").touch()
        with (
            self.assertRaises(rw.WorkspaceError) as failed,
            rw.codex_model_transport([]) as transport,
            socket.socket(socket.AF_UNIX) as client,
        ):
            client.settimeout(3)
            client.connect(str(transport.socket_path))
            client.sendall(b"CONNECT auth.openai.com:443 HTTP/1.1\r\n\r\n")
            self.assertIn(b"403 Forbidden", client.recv(4096))
            with subprocess.Popen(["sleep", "5"], start_new_session=True) as idle:
                self.assertLess(transport.wait(idle, timeout=2), 0)
        self.assertEqual(failed.exception.code, "CODEX_HOST_REFRESH_REQUIRED")
        self.assertFalse(transport.socket_path.exists())

    def test_runtime_provider_proxy_and_stdin(self):
        import tomllib

        for prompt in ([], ["test"]):
            with self.subTest(prompt=prompt), mock.patch.object(subprocess, "run") as child:
                child.return_value.returncode = 7
                self.assertEqual(codex_runtime.run("fixture", "test-model", "high", prompt), 7)
                args = child.call_args.args[0]
                config = tomllib.loads("\n".join(args[i + 1] for i, arg in enumerate(args) if arg == "-c"))
                self.assertEqual(config["model_provider"], "research")
                self.assertEqual(config["model_providers"]["research"], {
                    "name": "research", "base_url": "https://chatgpt.com/backend-api/codex",
                    "wire_api": "responses", "requires_openai_auth": True, "supports_websockets": False,
                })
                env = child.call_args.kwargs["env"]
                self.assertRegex(env["HTTPS_PROXY"], r"^http://127\.0\.0\.1:[1-9]\d*$")
                self.assertEqual(env["HTTP_PROXY"], env["HTTPS_PROXY"])
                self.assertEqual(child.call_args.kwargs["stdin"], subprocess.DEVNULL if prompt else None)
                self.assertEqual("exec" in args, bool(prompt))

    def test_failed_callback_kernel_result_requires_both_denials(self):
        import errno
        import subprocess

        hidden = FileNotFoundError(errno.ENOENT, "hidden")
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1)):
            for errors, mount_flags, expected in [
                ([hidden, OSError(errno.EROFS, "readonly")], os.ST_RDONLY, True),
                # Mode 0400 inputs fail the permission check before the mount check.
                ([hidden, PermissionError(errno.EACCES, "mode 0400")], os.ST_RDONLY, True),
                ([hidden, PermissionError(errno.EACCES, "mode 0400")], 0, False),
                ([PermissionError(errno.EACCES, "wrong boundary")], os.ST_RDONLY, False),
            ]:
                with (
                    mock.patch.object(codex_probe.os, "open", side_effect=errors),
                    mock.patch.object(
                        codex_probe.os, "statvfs", return_value=mock.Mock(f_flag=mount_flags)
                    ),
                ):
                    self.assertEqual(codex_probe.kernel_denials(Path("/synthetic-holdout")), expected)
