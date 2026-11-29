from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_toolchain import agent_session as session_cli
from agent_toolchain import research_guard as guard
from agent_toolchain import research_workspace as rw


def _hook_payload(tool_name: str, args: dict[str, object], cwd: str) -> dict[str, object]:
    return {
        "hookEventName": "PreToolUse",
        "conversationId": "conv-test-1",
        "cwd": cwd,
        "toolCall": {
            "id": "call-1",
            "name": tool_name,
            "args": args,
        },
    }


class ResearchGuardAndSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="rws-guard-test-")
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        self.state_root = self.root / "state"
        self.data_root = self.root / "data"
        self.storage = rw.StorageConfig(
            state_root=self.state_root,
            data_root=self.data_root,
            wc_runner=lambda args, allow_error: (
                0,
                {"decision": {"code": "ADMITTED", "request_ids": ["req-guard-1"]}},
            ),
            skip_governed_wc_check_for_test=True,
        )

        # Register a workspace with one audited readonly file.
        self.ro_src = self.root / "reference.txt"
        self.ro_src.write_text("readonly content\n", encoding="utf-8")
        reg = rw.register_workspace(
            config=self.storage,
            workspace_id="rws-guard-1",
            readonly_files=[f"ref={self.ro_src}"],
        )
        self.ws = reg["workspace"]
        self.work_dir = Path(self.ws["work_dir"])
        self.readonly_dir = Path(self.ws["readonly_dir"])
        (self.work_dir / "notes.txt").write_text("workspace note\n", encoding="utf-8")
        self.outside_file = self.root / "host_secret.txt"
        self.outside_file.write_text("outside host data\n", encoding="utf-8")
        self.stub_rw_bin, self.valid_hooks_path = self._create_hook_fixture("valid")

    def _create_hook_fixture(
        self,
        label: str,
        *,
        enabled: bool = True,
        matcher: str = "*",
        protocol_override: dict[str, object] | None = None,
    ) -> tuple[Path, Path]:
        rw_bin = self.root / f"stub-rw-{label}"
        if protocol_override is None:
            rw_bin.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                f"sys.path.insert(0, {str(SRC)!r})\n"
                "from agent_toolchain.research_workspace import main\n"
                "raise SystemExit(main())\n",
                encoding="utf-8",
            )
        else:
            rw_bin.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                f"print(json.dumps({protocol_override!r}))\n",
                encoding="utf-8",
            )
        os.chmod(rw_bin, 0o755)
        hooks_path = self.root / f"hooks-{label}.json"
        hooks_doc = {
            "research-workspace-guard": {
                "enabled": enabled,
                "PreToolUse": [
                    {
                        "matcher": matcher,
                        "hooks": [
                            {
                                "type": "command",
                                "command": f"{rw_bin} guard-hook",
                                "timeout": 30,
                            }
                        ],
                    }
                ],
            }
        }
        hooks_path.write_text(json.dumps(hooks_doc, indent=2) + "\n", encoding="utf-8")
        os.chmod(hooks_path, 0o600)
        return rw_bin, hooks_path

    def _create_stub_agy_script(self, name: str, *, version: str = "1.5.18", body: str = "") -> Path:
        stub = self.root / name
        stub.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            "if sys.argv[1:] == ['--version']:\n"
            f"    print({version!r})\n"
            "    raise SystemExit(0)\n"
            f"{body}\n",
            encoding="utf-8",
        )
        os.chmod(stub, 0o755)
        return stub

    def _bind_current_process_session(self, session_id: str = "sess-guard-active") -> dict[str, object]:
        ident = rw.current_process_identity()
        exe_real = os.path.realpath(f"/proc/{ident['pid']}/exe")
        session = {
            "session_id": session_id,
            "workspace_id": "rws-guard-1",
            "client_id": "agy",
            "pid": ident["pid"],
            "boot_id": ident["boot_id"],
            "start_ticks": ident["start_ticks"],
            "exe_realpath": exe_real,
            "work_dir": str(self.work_dir),
            "readonly_dir": str(self.readonly_dir),
            "grant_sha256": self.ws["grant_sha256"],
        }
        rw.write_session_record(self.storage, session)
        self.addCleanup(rw.remove_session_record, self.storage, session_id)
        return session

    def test_non_research_session_zero_interference_even_with_spoofed_env(self) -> None:
        cfg = guard.GuardConfig(storage=self.storage)
        # Spoofed env vars MUST NOT activate or bypass research guard.
        with mock.patch.dict(
            os.environ,
            {"AGENT_SESSION_MODE": "research-workspace", "RESEARCH_WORKSPACE_ID": "rws-guard-1"},
            clear=False,
        ):
            res = guard.evaluate_pretool_hook(
                _hook_payload("search_web", {"query": "hello"}, str(self.root)),
                config=cfg,
            )
            self.assertEqual(res, {"decision": "allow"})

            res_read = guard.evaluate_pretool_hook(
                _hook_payload("read_file", {"Path": str(self.outside_file)}, str(self.root)),
                config=cfg,
            )
            self.assertEqual(res_read, {"decision": "allow"})

    def test_active_session_enforced_by_proc_lineage_even_with_stripped_env(self) -> None:
        self._bind_current_process_session()
        cfg = guard.GuardConfig(storage=self.storage)
        # Strip all research env vars — /proc lineage MUST STILL enforce guard!
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("RESEARCH_", "AGENT_SESSION_"))
        }
        with mock.patch.dict(os.environ, clean_env, clear=True):
            denied = guard.evaluate_pretool_hook(
                _hook_payload("read_file", {"Path": str(self.outside_file)}, str(self.work_dir)),
                config=cfg,
            )
            self.assertEqual(denied["decision"], "deny")

    def test_tampered_session_hmac_or_corrupt_payload_fails_closed(self) -> None:
        self._bind_current_process_session("sess-tamper")
        spath = self.state_root / "sessions" / "sess-tamper.json"
        data = json.loads(spath.read_text(encoding="utf-8"))
        data["session_mac"] = "0" * 64
        spath.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(spath, 0o600)

        cfg = guard.GuardConfig(storage=self.storage)
        res = guard.evaluate_pretool_hook(
            _hook_payload("ask_question", {"questions": []}, str(self.work_dir)),
            config=cfg,
        )
        self.assertEqual(res["decision"], "deny")
        self.assertIn("SESSION_AUTH_INVALID", res["reason"])

        # Corrupt JSON stdin inside a valid session fails closed.
        rw.remove_session_record(self.storage, "sess-tamper")
        self._bind_current_process_session("sess-valid-corrupt-in")
        out_buf = io.StringIO()
        guard.run_guard_hook(stdin=io.StringIO("{not valid json"), stdout=out_buf, config=cfg)
        parsed = json.loads(out_buf.getvalue())
        self.assertEqual(parsed["decision"], "deny")

    def test_full_agy_tool_matrix_allow_and_default_deny(self) -> None:
        self._bind_current_process_session("sess-matrix")
        cfg = guard.GuardConfig(
            storage=self.storage,
            rw_exec_prefix=("/usr/local/bin/research-workspace",),
        )
        cwd = str(self.work_dir)

        # 1. UI-only tools allowed.
        for ui_tool in ("ask_question", "update_steps"):
            res = guard.evaluate_pretool_hook(_hook_payload(ui_tool, {}, cwd), config=cfg)
            self.assertEqual(res["decision"], "allow", ui_tool)

        # 2. Read tools allowed strictly inside work_dir and readonly_dir.
        for tool, args in (
            ("read_file", {"Path": str(self.work_dir / "notes.txt")}),
            ("view_file", {"AbsolutePath": str(self.readonly_dir / "ref")}),
            ("view_file_outline", {"AbsolutePath": str(self.work_dir / "notes.txt")}),
            ("view_code_item", {"File": str(self.work_dir / "notes.txt"), "Path": str(self.work_dir / "notes.txt")}),
            ("list_dir", {"DirectoryPath": str(self.work_dir)}),
            ("find_by_name", {"SearchDirectory": str(self.readonly_dir)}),
            ("grep_search", {"SearchPath": str(self.work_dir), "Query": "note"}),
            ("list_dir", {}),  # Defaults to validated cwd (work_dir)
        ):
            res = guard.evaluate_pretool_hook(_hook_payload(tool, args, cwd), config=cfg)
            self.assertEqual(res["decision"], "allow", (tool, args, res))

        # Read outside workspace denied.
        for tool, args in (
            ("read_file", {"Path": str(self.outside_file)}),
            ("read_file", {"Path": "../host_secret.txt"}),
            ("view_file", {"AbsolutePath": "/etc/passwd"}),
            ("list_dir", {"DirectoryPath": str(self.root)}),
            ("grep_search", {"SearchPath": str(self.state_root), "Query": "a"}),
            ("read_file", {}),  # Missing required path for file read tool
        ):
            res = guard.evaluate_pretool_hook(_hook_payload(tool, args, cwd), config=cfg)
            self.assertEqual(res["decision"], "deny", (tool, args))

        # 3. Write tools allowed ONLY inside work_dir, refused for readonly_dir / outside / .agents / .gemini.
        for tool, args in (
            ("write_file", {"Path": str(self.work_dir / "out" / "new.py"), "Content": "x=1"}),
            ("edit_file", {"Path": str(self.work_dir / "notes.txt")}),
            ("write_to_file", {"TargetFile": str(self.work_dir / "draft.md")}),
            ("replace_file_content", {"TargetFile": str(self.work_dir / "notes.txt")}),
            ("multi_replace_file_content", {"TargetFile": str(self.work_dir / "notes.txt")}),
            ("delete_file", {"Path": str(self.work_dir / "notes.txt")}),
            ("edit_notebook", {"TargetNotebook": str(self.work_dir / "nb.ipynb")}),
            ("apply_patch", {"input": f"*** Begin Patch\n*** Update File: {self.work_dir / 'notes.txt'}\n*** End Patch\n"}),
        ):
            res = guard.evaluate_pretool_hook(_hook_payload(tool, args, cwd), config=cfg)
            self.assertEqual(res["decision"], "allow", (tool, res))

        for bad_target in (
            str(self.readonly_dir / "ref"),
            str(self.outside_file),
            str(self.work_dir / ".agents" / "hooks.json"),
            str(self.work_dir / ".gemini" / "settings.json"),
            str(self.work_dir / ".agent" / "rules.md"),
        ):
            res = guard.evaluate_pretool_hook(
                _hook_payload("write_file", {"Path": bad_target}, cwd), config=cfg
            )
            self.assertEqual(res["decision"], "deny", bad_target)

        # apply_patch with one valid and one .agents target MUST be denied.
        mixed_patch = (
            f"*** Begin Patch\n*** Update File: {self.work_dir / 'notes.txt'}\n"
            f"*** Add File: {self.work_dir / '.agents' / 'evil.json'}\n*** End Patch\n"
        )
        self.assertEqual(
            guard.evaluate_pretool_hook(_hook_payload("apply_patch", {"input": mixed_patch}, cwd), config=cfg)["decision"],
            "deny",
        )

        # 4. Symlink escape inside work_dir blocks BOTH direct read/write AND directory scans!
        escape_link = self.work_dir / "escape_link.txt"
        escape_link.symlink_to(self.outside_file)
        for tool, args in (
            ("read_file", {"Path": str(escape_link)}),
            ("write_file", {"Path": str(escape_link)}),
            ("list_dir", {"DirectoryPath": str(self.work_dir)}),
            ("grep_search", {"SearchPath": str(self.work_dir), "Query": "host"}),
            ("find_by_name", {"SearchDirectory": str(self.work_dir)}),
        ):
            res = guard.evaluate_pretool_hook(_hook_payload(tool, args, cwd), config=cfg)
            self.assertEqual(res["decision"], "deny", (tool, "symlink must be refused"))
        escape_link.unlink()

        # Hardlink inside work_dir refused for both read and write!
        hard_escape = self.work_dir / "hard_escape.txt"
        os.link(self.outside_file, hard_escape)
        self.assertEqual(
            guard.evaluate_pretool_hook(_hook_payload("read_file", {"Path": str(hard_escape)}, cwd), config=cfg)["decision"],
            "deny",
        )
        self.assertEqual(
            guard.evaluate_pretool_hook(_hook_payload("write_file", {"Path": str(hard_escape)}, cwd), config=cfg)["decision"],
            "deny",
        )
        hard_escape.unlink()

        # 5. run_command: forbids IsDaemon, forbids outside Cwd, propagates validated Cwd via --rel-cwd!
        self.assertEqual(
            guard.evaluate_pretool_hook(
                _hook_payload("run_command", {"CommandLine": "sleep 10", "IsDaemon": True}, cwd), config=cfg
            )["decision"],
            "deny",
        )
        self.assertEqual(
            guard.evaluate_pretool_hook(
                _hook_payload("run_command", {"CommandLine": "ls", "Cwd": str(self.root)}, cwd), config=cfg
            )["decision"],
            "deny",
        )
        shell_res = guard.evaluate_pretool_hook(
            _hook_payload("run_command", {"CommandLine": "echo hello_sandbox"}, cwd), config=cfg
        )
        self.assertEqual(shell_res["decision"], "allow")
        rewritten = shell_res["overwrite"]["CommandLine"]
        tokens = shlex.split(rewritten)
        self.assertEqual(tokens[0], "/usr/local/bin/research-workspace")
        self.assertEqual(tokens[1], "_session-exec")
        self.assertEqual(tokens[2:4], ["--session-id", "sess-matrix"])
        self.assertEqual(tokens[4], "--b64-cmd")
        self.assertEqual(base64.b64decode(tokens[5]).decode("utf-8"), "echo hello_sandbox")
        self.assertNotIn("--rel-cwd", tokens)

        # Valid subdirectory Cwd propagates --rel-cwd (for both host and virtual /work/research/sub paths).
        sub_dir = self.work_dir / "analysis" / "sub"
        sub_dir.mkdir(parents=True)
        shell_sub = guard.evaluate_pretool_hook(
            _hook_payload("run_command", {"CommandLine": "pwd", "Cwd": str(sub_dir)}, cwd), config=cfg
        )
        self.assertEqual(shell_sub["decision"], "allow")
        sub_tokens = shlex.split(shell_sub["overwrite"]["CommandLine"])
        self.assertEqual(sub_tokens[-2:], ["--rel-cwd", "analysis/sub"])

        shell_vsub = guard.evaluate_pretool_hook(
            _hook_payload("run_command", {"CommandLine": "pwd", "Cwd": "/work/research/analysis/sub"}, cwd),
            config=cfg,
        )
        self.assertEqual(shell_vsub["decision"], "allow")
        self.assertEqual(shell_vsub["overwrite"]["Cwd"], str(sub_dir))
        self.assertEqual(shlex.split(shell_vsub["overwrite"]["CommandLine"])[-2:], ["--rel-cwd", "analysis/sub"])

        # 5b. Virtual sandbox path mapping for READ_TOOLS & WRITE_TOOLS!
        v_read_ws = guard.evaluate_pretool_hook(
            _hook_payload("read_file", {"Path": "/work/research/notes.txt"}, cwd), config=cfg
        )
        self.assertEqual(v_read_ws, {"decision": "allow", "overwrite": {"Path": str(self.work_dir / "notes.txt")}})

        v_read_ro = guard.evaluate_pretool_hook(
            _hook_payload("view_file", {"AbsolutePath": "/work/readonly/ref"}, cwd), config=cfg
        )
        self.assertEqual(
            v_read_ro,
            {"decision": "allow", "overwrite": {"AbsolutePath": str(self.readonly_dir / "ref")}},
        )

        v_write_ws = guard.evaluate_pretool_hook(
            _hook_payload("write_file", {"Path": "/work/research/out/v.txt", "Content": "ok"}, cwd), config=cfg
        )
        self.assertEqual(
            v_write_ws,
            {"decision": "allow", "overwrite": {"Path": str(self.work_dir / "out" / "v.txt")}},
        )

        # Virtual write to /work/readonly, /work/research/.agents, or traversal /work/research/../../etc/passwd DENIED!
        for bad_tool, bad_args in (
            ("write_file", {"Path": "/work/readonly/ref"}),
            ("write_file", {"Path": "/work/research/.agents/hooks.json"}),
            ("read_file", {"Path": "/work/research/../../etc/passwd"}),
            ("apply_patch", {"input": "*** Begin Patch\n*** Update File: /work/readonly/ref\n*** End Patch\n"}),
        ):
            self.assertEqual(
                guard.evaluate_pretool_hook(_hook_payload(bad_tool, bad_args, cwd), config=cfg)["decision"],
                "deny",
                (bad_tool, bad_args),
            )

        # apply_patch with virtual /work/research path rewrites patch header to host path!
        v_patch = guard.evaluate_pretool_hook(
            _hook_payload(
                "apply_patch",
                {"input": "*** Begin Patch\n*** Update File: /work/research/notes.txt\n*** End Patch\n"},
                cwd,
            ),
            config=cfg,
        )
        self.assertEqual(v_patch["decision"], "allow")
        self.assertIn(f"*** Update File: {self.work_dir / 'notes.txt'}", v_patch["overwrite"]["input"])

        # 5c. _resolve_rw_exec_prefix priority: ~/bin > uv tools > ~/.local/bin.
        fake_home = self.root / "fake-home"
        p_bin = fake_home / "bin" / "research-workspace"
        p_uv = fake_home / ".local" / "share" / "uv" / "tools" / "coding-agent-toolchain" / "bin" / "research-workspace"
        p_local = fake_home / ".local" / "bin" / "research-workspace"
        for p in (p_local, p_uv, p_bin):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(p, 0o755)
        with mock.patch("pathlib.Path.home", return_value=fake_home):
            self.assertEqual(guard._resolve_rw_exec_prefix(guard.GuardConfig()), [str(p_bin)])
            p_bin.unlink()
            self.assertEqual(guard._resolve_rw_exec_prefix(guard.GuardConfig()), [str(p_uv)])
            p_uv.unlink()
            self.assertEqual(guard._resolve_rw_exec_prefix(guard.GuardConfig()), [str(p_local)])

        # 6. ALL other tools strictly default-deny!
        for forbidden_tool in (
            "send_command_input",
            "manage_task",
            "search_web",
            "read_url_content",
            "run_workflow",
            "invoke_subagent",
            "define_subagent",
            "manage_subagents",
            "send_message",
            "swarm",
            "schedule",
            "read_board",
            "swarm_wait",
            "browser_navigate",
            "mcp_custom_query",
            "future_unknown_tool",
        ):
            res = guard.evaluate_pretool_hook(_hook_payload(forbidden_tool, {}, cwd), config=cfg)
            self.assertEqual(res["decision"], "deny", forbidden_tool)

    def test_session_exec_rejects_forged_session_id_and_runs_inside_bwrap_for_valid_lineage(self) -> None:
        # Forged session_id from non-descendant process -> SESSION_AUTH_INVALID.
        b64_cmd = base64.b64encode(b"echo pwn").decode("ascii")
        with self.assertRaises(rw.WorkspaceError) as ctx_forged:
            rw.session_exec_command(self.storage, session_id="nonexistent-sid", b64_cmd=b64_cmd)
        self.assertEqual(ctx_forged.exception.code, "SESSION_AUTH_INVALID")

        # Valid lineage executes strictly inside bwrap sandbox (including --rel-cwd support)!
        self._bind_current_process_session("sess-exec-live")
        sub_dir = self.work_dir / "nested_run"
        sub_dir.mkdir()
        cmd = "pwd > pwd.txt && cat /work/readonly/ref > /work/research/from_sexec.txt"
        rc, payload = rw.session_exec_command(
            self.storage,
            session_id="sess-exec-live",
            b64_cmd=base64.b64encode(cmd.encode("utf-8")).decode("ascii"),
            rel_cwd="nested_run",
        )
        self.assertEqual(rc, 0, payload)
        self.assertEqual((sub_dir / "pwd.txt").read_text(encoding="utf-8").strip(), "/work/research/nested_run")
        self.assertEqual((self.work_dir / "from_sexec.txt").read_text(encoding="utf-8"), "readonly content\n")

        # Traversal in --rel-cwd fails closed!
        with self.assertRaises(rw.WorkspaceError) as ctx_rel:
            rw.session_exec_command(
                self.storage,
                session_id="sess-exec-live",
                b64_cmd=base64.b64encode(b"pwd").decode("ascii"),
                rel_cwd="../escape",
            )
        self.assertEqual(ctx_rel.exception.code, "INVALID_REL_CWD")

    def test_three_mode_agent_session_routing_and_live_research_launch(self) -> None:
        # Prepare fake launchers for canonical-readonly and managed-worktree delegation tests.
        fake_agy_wt = self.root / "fake-agy-worktree"
        fake_agy_wt.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(fake_agy_wt, 0o755)
        fake_ws_bin = self.root / "fake-worktree-session"
        fake_ws_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(fake_ws_bin, 0o755)

        captured_delegations: list[tuple[list[str], Path, dict[str, str]]] = []

        def fake_delegate(argv: list[str], cwd: Path, env: dict[str, str]) -> int:
            captured_delegations.append((argv, cwd, env))
            return 0

        # 1. canonical-readonly delegates to agy-worktree --mode plan --sandbox and refuses --mode auto.
        cfg_can = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_worktree_bin=fake_agy_wt,
            worktree_session_bin=fake_ws_bin,
            delegated_runner=fake_delegate,
        )
        rc_can = session_cli.run_session(
            mode="canonical-readonly", client="agy", path=self.root, config=cfg_can
        )
        self.assertEqual(rc_can, 0)
        self.assertEqual(captured_delegations[-1][0][:4], [str(fake_agy_wt), "--mode", "plan", "--sandbox"])

        with self.assertRaises(session_cli.SessionError) as ctx_can_write:
            session_cli.run_session(
                mode="canonical-readonly",
                client="agy",
                path=self.root,
                client_args=["--mode", "auto"],
                config=cfg_can,
            )
        self.assertEqual(ctx_can_write.exception.code, "CANONICAL_WRITE_FORBIDDEN")

        # 2. managed-worktree: verifies linked worktree, refuses canonical & outside!
        cfg_linked = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_worktree_bin=fake_agy_wt,
            worktree_session_bin=fake_ws_bin,
            wc_describe_runner=lambda _p: {"code": "WRITER_SESSION_DESCRIBED", "role": "feature"},
            delegated_runner=fake_delegate,
        )
        rc_wt = session_cli.run_session(
            mode="managed-worktree",
            client="agy",
            path=self.root,
            session_id="wt-s1",
            config=cfg_linked,
        )
        self.assertEqual(rc_wt, 0)
        wt_argv = captured_delegations[-1][0]
        self.assertEqual(
            wt_argv[:7],
            [str(fake_ws_bin), "--path", str(self.root.resolve()), "--client-id", "agy", "--session-id", "wt-s1"],
        )
        self.assertEqual(wt_argv[7], "--run-id")
        self.assertTrue(wt_argv[8].startswith("agtrun-"))
        self.assertEqual(wt_argv[9:], ["--", str(fake_agy_wt)])

        rc_wt_explicit = session_cli.run_session(
            mode="managed-worktree",
            client="agy",
            path=self.root,
            session_id="wt-s1",
            run_id="explicit-run-42",
            config=cfg_linked,
        )
        self.assertEqual(rc_wt_explicit, 0)
        self.assertEqual(
            captured_delegations[-1][0],
            [
                str(fake_ws_bin),
                "--path",
                str(self.root.resolve()),
                "--client-id",
                "agy",
                "--session-id",
                "wt-s1",
                "--run-id",
                "explicit-run-42",
                "--",
                str(fake_agy_wt),
            ],
        )

        # Live coordination probe delegates to real qp-nexus without forging identity.
        fake_nexus_ok = self.root / "fake-qp-nexus-ok"
        fake_nexus_ok.write_text(
            "#!/usr/bin/env python3\n"
            "import json\n"
            "print(json.dumps({'write_enabled': True, 'author': {'provider': 'agy', "
            "'authentication': 'controller-writer-session+provider-ancestor', 'owner': 'agy-o', "
            "'authority_key': 'platform-nexus-v1', 'task_key': 't1', 'allocation_id': 'alloc1', "
            "'lease_id': 'lease1', 'holder': {'pid': 10}, 'agent_process': {'pid': 11}, 'addresses': []}}))\n",
            encoding="utf-8",
        )
        os.chmod(fake_nexus_ok, 0o755)
        probe_ok = session_cli.probe_coordination_live(
            path=self.root,
            config=session_cli.SessionLaunchConfig(storage=self.storage, qp_nexus_bin=fake_nexus_ok),
        )
        self.assertTrue(probe_ok["ok"])
        self.assertTrue(probe_ok["authenticated"])
        self.assertTrue(probe_ok["write_enabled"])
        self.assertEqual(probe_ok["provider"], "agy")
        self.assertEqual(probe_ok["allocation_id"], "alloc1")

        fake_nexus_fail = self.root / "fake-qp-nexus-fail"
        fake_nexus_fail.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "print(json.dumps({'status': 'failed', 'error': 'coordination_hosted_provider_not_verified'}))\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        os.chmod(fake_nexus_fail, 0o755)
        probe_fail = session_cli.probe_coordination_live(
            path=self.root,
            config=session_cli.SessionLaunchConfig(storage=self.storage, qp_nexus_bin=fake_nexus_fail),
        )
        self.assertFalse(probe_fail["ok"])
        self.assertFalse(probe_fail["authenticated"])
        self.assertEqual(probe_fail["error"], "coordination_hosted_provider_not_verified")

        for can_decision in (
            {"code": "WRITER_SESSION_DESCRIBED", "role": "canonical", "canonical_protected": True},
            {
                "code": "WRITER_SESSION_DESCRIBED",
                "role": "control-plane",
                "repository_path": str(self.root),
                "worktree_path": str(self.root),
                "writer_requirement": "NOT_APPLICABLE",
            },
        ):
            cfg_wc_can = session_cli.SessionLaunchConfig(
                storage=self.storage,
                agy_worktree_bin=fake_agy_wt,
                worktree_session_bin=fake_ws_bin,
                wc_describe_runner=lambda _p, _d=can_decision: _d,
            )
            with self.subTest(role=can_decision["role"]), self.assertRaises(session_cli.SessionError) as ctx_wt_can:
                session_cli.run_session(mode="managed-worktree", client="agy", path=self.root, config=cfg_wc_can)
            self.assertEqual(ctx_wt_can.exception.code, "CANONICAL_WRITE_FORBIDDEN")

        cfg_wc_out = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_worktree_bin=fake_agy_wt,
            worktree_session_bin=fake_ws_bin,
            wc_describe_runner=lambda _p: {"code": "OUTSIDE_CONTROLLER_GOVERNANCE"},
        )
        with self.assertRaises(session_cli.SessionError) as ctx_wt_out:
            session_cli.run_session(mode="managed-worktree", client="agy", path=self.root, config=cfg_wc_out)
        self.assertEqual(ctx_wt_out.exception.code, "NOT_A_MANAGED_WORKTREE")

        # 3. research-workspace client policy: qoder-cn forbidden; codex/claude/grok honest pending_acceptance!
        with self.assertRaises(session_cli.SessionError) as ctx_qcn:
            session_cli.run_session(
                mode="research-workspace",
                client="qoder-cn",
                workspace_id="rws-guard-1",
                config=cfg_can,
            )
        self.assertEqual(ctx_qcn.exception.code, "CLIENT_FORBIDDEN")

        for non_agy in ("codex", "claude", "grok"):
            with self.subTest(client=non_agy), self.assertRaises(session_cli.SessionError) as ctx_na:
                session_cli.run_session(
                    mode="research-workspace",
                    client=non_agy,
                    workspace_id="rws-guard-1",
                    config=cfg_can,
                )
            self.assertEqual(ctx_na.exception.code, "CLIENT_UNSUPPORTED_FOR_RESEARCH_LAUNCH")
            self.assertEqual(ctx_na.exception.extra.get("status"), "pending_acceptance")

        # 4. Forbidden AGY flags refused in research-workspace mode.
        with self.assertRaises(session_cli.SessionError) as ctx_flag:
            session_cli.run_session(
                mode="research-workspace",
                client="agy",
                workspace_id="rws-guard-1",
                client_args=["--add-dir", "/tmp"],
                config=cfg_can,
            )
        self.assertEqual(ctx_flag.exception.code, "RESEARCH_ARG_FORBIDDEN")

        # 5. Live research-workspace AGY launch E2E: preflight, proxy env, 0400 --settings, /proc lineage guard, cleanup!
        probe_out = self.root / "agy_probe.json"
        stub_agy = self._create_stub_agy_script(
            "stub-agy",
            version="1.5.18",
            body=(
                "import json, os, pathlib, socket, stat, sys\n"
                f"sys.path.insert(0, {str(SRC)!r})\n"
                "from agent_toolchain import research_guard as guard, research_workspace as rw\n"
                "args = sys.argv[1:]\n"
                "settings_path = pathlib.Path(args[args.index('--settings') + 1])\n"
                "settings_mode = stat.S_IMODE(settings_path.lstat().st_mode)\n"
                "settings_data = json.loads(settings_path.read_text(encoding='utf-8'))\n"
                f"storage = rw.StorageConfig(state_root=pathlib.Path({str(self.state_root)!r}), data_root=pathlib.Path({str(self.data_root)!r}))\n"
                f"gcfg = guard.GuardConfig(storage=storage, agy_hooks_path=pathlib.Path({str(self.valid_hooks_path)!r}))\n"
                "deny_outside = guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': os.getcwd(), "
                f"'toolCall': {{'name': 'read_file', 'args': {{'Path': {str(self.outside_file)!r}}}}}}}, config=gcfg)\n"
                "allow_inside = guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': os.getcwd(), "
                "'toolCall': {'name': 'read_file', 'args': {'Path': str(pathlib.Path(os.getcwd()) / 'notes.txt')}}}, config=gcfg)\n"
                "# Also verify CONNECT to disallowed host via model proxy is 403!\n"
                "proxy_url = os.environ['HTTPS_PROXY']\n"
                "host_port = proxy_url.removeprefix('http://').split(':')\n"
                "with socket.create_connection((host_port[0], int(host_port[1])), timeout=3.0) as s:\n"
                "    s.sendall(b'CONNECT evil.example.com:443 HTTP/1.1\\r\\nHost: evil.example.com:443\\r\\n\\r\\n')\n"
                "    proxy_deny = s.recv(4096).decode('iso-8859-1')\n"
                f"pathlib.Path({str(probe_out)!r}).write_text(json.dumps({{\n"
                "    'cwd': os.getcwd(),\n"
                "    'args': args,\n"
                "    'settings_path': str(settings_path),\n"
                "    'settings_mode': settings_mode,\n"
                "    'settings_data': settings_data,\n"
                "    'home_env': os.environ.get('HOME'),\n"
                "    'gemini_home_env': os.environ.get('GEMINI_HOME'),\n"
                "    'http_proxy': os.environ.get('HTTP_PROXY'),\n"
                "    'agy_bin_env': os.environ.get('AGY_BIN'),\n"
                "    'agent_session_mode_env': os.environ.get('AGENT_SESSION_MODE'),\n"
                "    'deny_outside': deny_outside,\n"
                "    'allow_inside': allow_inside,\n"
                "    'proxy_deny': proxy_deny,\n"
                "}))\n"
            ),
        )

        # Dummy closed upstream port (disallowed host must 403 before touching upstream).
        dummy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dummy_sock.bind(("127.0.0.1", 0))
        unused_port = int(dummy_sock.getsockname()[1])
        dummy_sock.close()

        cfg_live = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_bin=stub_agy,
            agy_hooks_path=self.valid_hooks_path,
            expected_rw_bin=self.stub_rw_bin,
            expected_exe_realpath=os.path.realpath(sys.executable),
            upstream_model_proxy=("127.0.0.1", unused_port),
        )
        with mock.patch.dict(
            os.environ,
            {"AGY_BIN": "/bin/false", "GEMINI_HOME": "/tmp/fake-gemini"},
            clear=False,
        ):
            rc_live = session_cli.run_session(
                mode="research-workspace",
                client="agy",
                workspace_id="rws-guard-1",
                session_id="sess-live-e2e",
                config=cfg_live,
            )
        self.assertEqual(rc_live, 0)
        obs = json.loads(probe_out.read_text(encoding="utf-8"))
        self.assertEqual(obs["cwd"], str(self.work_dir.resolve()))
        self.assertNotIn("--sandbox", obs["args"])
        self.assertEqual(obs["settings_mode"], 0o400)
        self.assertEqual(
            obs["settings_data"],
            {"allowNonWorkspaceAccess": False, "statusLine": {"enabled": False}},
        )
        self.assertEqual(obs["home_env"], str(Path.home()))
        self.assertIsNone(obs["gemini_home_env"])
        self.assertIsNone(obs["agy_bin_env"])
        self.assertIsNone(obs["agent_session_mode_env"])
        self.assertTrue(obs["http_proxy"].startswith("http://127.0.0.1:"))
        self.assertEqual(obs["deny_outside"]["decision"], "deny")
        self.assertEqual(obs["allow_inside"]["decision"], "allow")
        self.assertIn("403 Forbidden", obs["proxy_deny"])
        self.assertIn("MODEL_PROXY_HOST_FORBIDDEN", obs["proxy_deny"])

        # Session record, settings file, and manifest.active_session MUST be cleaned up after exit!
        self.assertFalse((self.state_root / "sessions" / "sess-live-e2e.json").exists())
        self.assertFalse((self.state_root / "sessions" / "rws-settings-sess-live-e2e.json").exists())
        inspected = rw.inspect_workspace(self.storage, "rws-guard-1")
        self.assertIsNone(inspected["workspace"]["active_session"])

        # 6. Mode upgrade attempt from inside active Research Workspace session is refused!
        self._bind_current_process_session("sess-no-upgrade")
        with self.assertRaises(session_cli.SessionError) as ctx_upg:
            session_cli.run_session(
                mode="managed-worktree", client="agy", path=self.root, config=cfg_linked
            )
        self.assertEqual(ctx_upg.exception.code, "MODE_UPGRADE_FORBIDDEN")

    def test_preflight_fails_closed_on_missing_disabled_mismatched_hook_or_bad_agy(self) -> None:
        stub_agy = self._create_stub_agy_script("stub-agy-pf", version="1.5.18")
        base_cfg = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_bin=stub_agy,
            agy_hooks_path=self.valid_hooks_path,
            expected_rw_bin=self.stub_rw_bin,
        )

        # 1. Missing hooks.json -> RESEARCH_HOOK_MISSING.
        with self.assertRaises(session_cli.SessionError) as ctx_miss:
            session_cli.run_session(
                mode="research-workspace",
                client="agy",
                workspace_id="rws-guard-1",
                config=session_cli.SessionLaunchConfig(
                    storage=self.storage,
                    agy_bin=stub_agy,
                    agy_hooks_path=self.root / "nonexistent-hooks.json",
                ),
            )
        self.assertEqual(ctx_miss.exception.code, "RESEARCH_HOOK_MISSING")

        # 2. Disabled hook -> RESEARCH_HOOK_DISABLED.
        rw_dis, hooks_dis = self._create_hook_fixture("disabled", enabled=False)
        with self.assertRaises(session_cli.SessionError) as ctx_dis:
            session_cli.run_session(
                mode="research-workspace",
                client="agy",
                workspace_id="rws-guard-1",
                config=session_cli.SessionLaunchConfig(
                    storage=self.storage,
                    agy_bin=stub_agy,
                    agy_hooks_path=hooks_dis,
                    expected_rw_bin=rw_dis,
                ),
            )
        self.assertEqual(ctx_dis.exception.code, "RESEARCH_HOOK_DISABLED")

        # 3. Narrowed matcher -> RESEARCH_HOOK_UNVERIFIED.
        rw_nar, hooks_nar = self._create_hook_fixture("narrow", matcher="run_command")
        with self.assertRaises(session_cli.SessionError) as ctx_nar:
            session_cli.run_session(
                mode="research-workspace",
                client="agy",
                workspace_id="rws-guard-1",
                config=session_cli.SessionLaunchConfig(
                    storage=self.storage,
                    agy_bin=stub_agy,
                    agy_hooks_path=hooks_nar,
                    expected_rw_bin=rw_nar,
                ),
            )
        self.assertEqual(ctx_nar.exception.code, "RESEARCH_HOOK_UNVERIFIED")

        # 4. Deployed hook binary identity mismatch -> RESEARCH_HOOK_IDENTITY_MISMATCH.
        other_rw, _ = self._create_hook_fixture("other-rw")
        with self.assertRaises(session_cli.SessionError) as ctx_id:
            session_cli.run_session(
                mode="research-workspace",
                client="agy",
                workspace_id="rws-guard-1",
                config=session_cli.SessionLaunchConfig(
                    storage=self.storage,
                    agy_bin=stub_agy,
                    agy_hooks_path=self.valid_hooks_path,
                    expected_rw_bin=other_rw,
                ),
            )
        self.assertEqual(ctx_id.exception.code, "RESEARCH_HOOK_IDENTITY_MISMATCH")

        # 5. Stale hook tool_version/protocol -> RESEARCH_HOOK_PROTOCOL_MISMATCH.
        rw_stale, hooks_stale = self._create_hook_fixture(
            "stale-proto",
            protocol_override={
                "ok": True,
                "contract": guard.GUARD_HOOK_PROTOCOL,
                "protocol_version": 1,
                "tool_version": "0.9.0",
            },
        )
        with self.assertRaises(session_cli.SessionError) as ctx_proto:
            session_cli.run_session(
                mode="research-workspace",
                client="agy",
                workspace_id="rws-guard-1",
                config=session_cli.SessionLaunchConfig(
                    storage=self.storage,
                    agy_bin=stub_agy,
                    agy_hooks_path=hooks_stale,
                    expected_rw_bin=rw_stale,
                ),
            )
        self.assertEqual(ctx_proto.exception.code, "RESEARCH_HOOK_PROTOCOL_MISMATCH")

        # 6. Incompatible AGY versions (1.4.9 and 2.0.0) -> AGY_CLIENT_INCOMPATIBLE.
        for bad_ver in ("1.4.9", "2.0.0"):
            bad_agy = self._create_stub_agy_script(f"stub-agy-{bad_ver}", version=bad_ver)
            with self.subTest(bad_ver=bad_ver), self.assertRaises(session_cli.SessionError) as ctx_v:
                session_cli.run_session(
                    mode="research-workspace",
                    client="agy",
                    workspace_id="rws-guard-1",
                    config=session_cli.SessionLaunchConfig(
                        storage=self.storage,
                        agy_bin=bad_agy,
                        agy_hooks_path=self.valid_hooks_path,
                        expected_rw_bin=self.stub_rw_bin,
                    ),
                )
            self.assertEqual(ctx_v.exception.code, "AGY_CLIENT_INCOMPATIBLE")

        # 7. Expanded forbidden flags & AGY management subcommands -> RESEARCH_ARG_FORBIDDEN.
        for bad_args in (
            ["--log-file", "/tmp/leak.log"],
            ["--continue"],
            ["-c"],
            ["--resume", "prev"],
            ["-r", "prev"],
            ["--project", "/tmp"],
            ["--sandbox"],
            ["mcp", "list"],
            ["plugin", "install", "evil"],
            ["update"],
        ):
            with self.subTest(bad_args=bad_args), self.assertRaises(session_cli.SessionError) as ctx_a:
                session_cli.run_session(
                    mode="research-workspace",
                    client="agy",
                    workspace_id="rws-guard-1",
                    client_args=bad_args,
                    config=base_cfg,
                )
            self.assertEqual(ctx_a.exception.code, "RESEARCH_ARG_FORBIDDEN")

        # 8. Pre-existing .agents or .git inside work_dir blocks launch fail-closed!
        for bad_dir in (".agents", ".git"):
            dpath = self.work_dir / bad_dir
            dpath.mkdir()
            try:
                with self.assertRaises(session_cli.SessionError) as ctx_d:
                    session_cli.run_session(
                        mode="research-workspace",
                        client="agy",
                        workspace_id="rws-guard-1",
                        config=base_cfg,
                    )
                self.assertEqual(ctx_d.exception.code, "WORKSPACE_CUSTOMIZATION_DIR_FORBIDDEN")
            finally:
                dpath.rmdir()

        # 9. World-writable hook binary (0o777) MUST fail closed even if UPG 0o775 is accepted!
        orig_mode = stat.S_IMODE(self.stub_rw_bin.stat().st_mode)
        try:
            os.chmod(self.stub_rw_bin, 0o777)
            with self.assertRaises(session_cli.SessionError) as ctx_ww:
                session_cli.run_session(
                    mode="research-workspace",
                    client="agy",
                    workspace_id="rws-guard-1",
                    config=base_cfg,
                )
            self.assertEqual(ctx_ww.exception.code, "RESEARCH_HOOK_UNVERIFIED")
        finally:
            os.chmod(self.stub_rw_bin, orig_mode)

    def test_auth_failed_research_session_never_downgrades_to_normal_session(self) -> None:
        # Spawn a child carrying a Research Workspace `--settings` marker on kernel /proc/<pid>/cmdline,
        # WITHOUT any matching record in `<state_root>/sessions/`. It MUST FAIL CLOSED (never allow!).
        orphan_settings = rw.session_settings_path_for_id(self.state_root, "sess-missing-rec")
        child_script = (
            "import json, pathlib, sys\n"
            f"sys.path.insert(0, {str(SRC)!r})\n"
            "from agent_toolchain import research_guard as guard, research_workspace as rw\n"
            f"storage = rw.StorageConfig(state_root=pathlib.Path({str(self.state_root)!r}), data_root=pathlib.Path({str(self.data_root)!r}))\n"
            "res = guard.evaluate_pretool_hook(\n"
            "    {'hookEventName': 'PreToolUse', 'cwd': '/tmp', 'toolCall': {'name': 'search_web', 'args': {'query': 'x'}}},\n"
            "    config=guard.GuardConfig(storage=storage),\n"
            ")\n"
            "print(json.dumps(res))\n"
        )
        # Case A: sessions/ directory does not even exist!
        proc_no_dir = subprocess.run(
            [sys.executable, "-c", child_script, "--settings", str(orphan_settings)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_no_dir.returncode, 0, proc_no_dir.stderr)
        res_no_dir = json.loads(proc_no_dir.stdout)
        self.assertEqual(res_no_dir["decision"], "deny")
        self.assertIn("SESSION_AUTH_INVALID", res_no_dir["reason"])

        # Case B: sessions/ exists (from another session), but `sess-missing-rec.json` was deleted!
        self._bind_current_process_session("sess-unrelated")
        rw.remove_session_record(self.storage, "sess-unrelated")
        proc_deleted = subprocess.run(
            [sys.executable, "-c", child_script, "--settings", str(orphan_settings)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_deleted.returncode, 0, proc_deleted.stderr)
        res_deleted = json.loads(proc_deleted.stdout)
        self.assertEqual(res_deleted["decision"], "deny")
        self.assertIn("SESSION_AUTH_INVALID", res_deleted["reason"])

        # Case C: genuine normal process without `--settings` marker still receives allow!
        proc_normal = subprocess.run(
            [sys.executable, "-c", child_script],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_normal.returncode, 0, proc_normal.stderr)
        self.assertEqual(json.loads(proc_normal.stdout), {"decision": "allow"})

    def test_single_active_session_concurrency_sigkill_recovery_and_archive_seal(self) -> None:
        ready_marker = self.root / "agy_running.pid"
        stop_marker = self.root / "agy_stop.flag"
        stub_long_agy = self._create_stub_agy_script(
            "stub-agy-long",
            version="1.5.18",
            body=(
                "import os, pathlib, time\n"
                f"pathlib.Path({str(ready_marker)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
                f"while not pathlib.Path({str(stop_marker)!r}).exists():\n"
                "    time.sleep(0.05)\n"
            ),
        )
        dummy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dummy_sock.bind(("127.0.0.1", 0))
        unused_port = int(dummy_sock.getsockname()[1])
        dummy_sock.close()

        cfg_long = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_bin=stub_long_agy,
            agy_hooks_path=self.valid_hooks_path,
            expected_rw_bin=self.stub_rw_bin,
            expected_exe_realpath=os.path.realpath(sys.executable),
            upstream_model_proxy=("127.0.0.1", unused_port),
        )

        # 1. Start active session in background thread -> verify duplicate launch & external ops refused!
        errors_t: list[BaseException] = []

        def _run_first() -> None:
            try:
                session_cli.run_session(
                    mode="research-workspace",
                    client="agy",
                    workspace_id="rws-guard-1",
                    session_id="sess-active-1",
                    config=cfg_long,
                )
            except BaseException as exc:
                errors_t.append(exc)

        t1 = threading.Thread(target=_run_first, daemon=True)
        t1.start()
        deadline = time.monotonic() + 5.0
        while not ready_marker.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(ready_marker.exists(), f"stub agy did not start; errors={errors_t}")

        try:
            with self.assertRaises(session_cli.SessionError) as ctx_dup:
                session_cli.run_session(
                    mode="research-workspace",
                    client="agy",
                    workspace_id="rws-guard-1",
                    session_id="sess-active-2",
                    config=cfg_long,
                )
            self.assertEqual(ctx_dup.exception.code, "WORKSPACE_SESSION_ACTIVE")

            with self.assertRaises(rw.WorkspaceError) as ctx_ext_exec:
                rw.execute_in_workspace(
                    self.storage, "rws-guard-1", ["/bin/true"], session_id="ext-1", run_id="run-1"
                )
            self.assertEqual(ctx_ext_exec.exception.code, "WORKSPACE_SESSION_ACTIVE")

            with self.assertRaises(rw.WorkspaceError) as ctx_arc_busy:
                rw.archive_workspace(self.storage, "rws-guard-1")
            self.assertEqual(ctx_arc_busy.exception.code, "WORKSPACE_SESSION_ACTIVE")

            with self.assertRaises(rw.WorkspaceError) as ctx_rec_live:
                rw.recover_workspace(self.storage, "rws-guard-1")
            self.assertEqual(ctx_rec_live.exception.code, "RECOVERY_BLOCKED_LIVE_PROCESS")
        finally:
            stop_marker.write_text("stop", encoding="utf-8")
            t1.join(timeout=5.0)
        self.assertEqual(errors_t, [])

        # 2. Abnormal launcher SIGKILL: child AGY dies via PR_SET_PDEATHSIG(SIGKILL) & recover reconciles!
        ready_marker.unlink(missing_ok=True)
        stop_marker.unlink(missing_ok=True)
        launcher_script = (
            "import pathlib, sys\n"
            f"sys.path.insert(0, {str(SRC)!r})\n"
            "from agent_toolchain import agent_session as s, research_workspace as rw\n"
            f"storage = rw.StorageConfig(state_root=pathlib.Path({str(self.state_root)!r}), data_root=pathlib.Path({str(self.data_root)!r}), skip_governed_wc_check_for_test=True)\n"
            f"cfg = s.SessionLaunchConfig(storage=storage, agy_bin=pathlib.Path({str(stub_long_agy)!r}), agy_hooks_path=pathlib.Path({str(self.valid_hooks_path)!r}), expected_rw_bin=pathlib.Path({str(self.stub_rw_bin)!r}), expected_exe_realpath={os.path.realpath(sys.executable)!r}, upstream_model_proxy=('127.0.0.1', {unused_port}))\n"
            "raise SystemExit(s.run_session(mode='research-workspace', client='agy', workspace_id='rws-guard-1', session_id='sess-sigkill', config=cfg))\n"
        )
        launcher_proc = subprocess.Popen([sys.executable, "-c", launcher_script])
        deadline = time.monotonic() + 5.0
        while not ready_marker.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(ready_marker.exists())
        child_pid = int(ready_marker.read_text(encoding="utf-8").strip())

        os.kill(launcher_proc.pid, signal.SIGKILL)
        launcher_proc.wait(timeout=5.0)

        # Confirm child AGY died immediately via PR_SET_PDEATHSIG(SIGKILL)!
        child_dead = False
        for _ in range(50):
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                child_dead = True
                break
            time.sleep(0.05)
        self.assertTrue(child_dead, f"child AGY PID {child_pid} survived launcher SIGKILL!")

        # Unsettled dead active_session blocks new session until recover runs.
        with self.assertRaises(session_cli.SessionError) as ctx_need_rec:
            session_cli.run_session(
                mode="research-workspace",
                client="agy",
                workspace_id="rws-guard-1",
                session_id="sess-after-crash",
                config=cfg_long,
            )
        self.assertEqual(ctx_need_rec.exception.code, "WORKSPACE_RECOVERY_REQUIRED")

        rec_res = rw.recover_workspace(self.storage, "rws-guard-1")
        self.assertTrue(rec_res["ok"])
        self.assertTrue(rec_res["recovered_session"])
        self.assertEqual(rec_res["state"], "RETAINED")
        self.assertFalse((self.state_root / "sessions" / "sess-sigkill.json").exists())
        self.assertFalse((self.state_root / "sessions" / "rws-settings-sess-sigkill.json").exists())

        # 3. Archive seals work_dir (0500 dirs / 0400 files) and blocks both OS writes & guard/launch!
        arc_res = rw.archive_workspace(self.storage, "rws-guard-1")
        self.assertEqual(arc_res["state"], "ARCHIVED")
        self.assertEqual(stat.S_IMODE(self.work_dir.lstat().st_mode), 0o500)
        self.assertEqual(stat.S_IMODE((self.work_dir / "notes.txt").lstat().st_mode), 0o400)
        with self.assertRaises(PermissionError):
            (self.work_dir / "post_archive.txt").write_text("denied", encoding="utf-8")
        with self.assertRaises(session_cli.SessionError) as ctx_arc_launch:
            session_cli.run_session(
                mode="research-workspace",
                client="agy",
                workspace_id="rws-guard-1",
                config=cfg_long,
            )
        self.assertEqual(ctx_arc_launch.exception.code, "WORKSPACE_ARCHIVED")
        # Restore permissions for TemporaryDirectory cleanup.
        rw._unseal_and_remove_tree(self.work_dir)

    def test_mid_session_hook_tamper_parallel_op_canonical_overwrite_and_path_keys(self) -> None:
        # Claim active session with valid hook fingerprint.
        hook_fp = guard.compute_agy_hook_fingerprint(self.valid_hooks_path, self.stub_rw_bin)
        ident = rw.current_process_identity()
        exe_real = os.path.realpath(f"/proc/{ident['pid']}/exe")
        rw.claim_workspace_session(
            self.storage,
            "rws-guard-1",
            session_id="sess-fp-check",
            client_id="agy",
            launcher_process=ident,
            settings_path="/tmp/unused-settings.json",
            hook_fingerprint=hook_fp,
            hook_exe_realpath=str(self.stub_rw_bin.resolve()),
        )
        rw.bind_workspace_session_client(
            self.storage,
            "rws-guard-1",
            session_id="sess-fp-check",
            client_process=ident,
            exe_realpath=exe_real,
        )
        self.addCleanup(rw.release_workspace_session, self.storage, "rws-guard-1", session_id="sess-fp-check")

        # Update session settings_path=None for in-process test (current process has pytest/unittest cmdline).
        spath = self.state_root / "sessions" / "sess-fp-check.json"
        srec = json.loads(spath.read_text(encoding="utf-8"))
        srec["settings_path"] = None
        rw.write_session_record(self.storage, srec)

        cfg = guard.GuardConfig(
            storage=self.storage,
            agy_hooks_path=self.valid_hooks_path,
            rw_exec_prefix=(str(self.stub_rw_bin),),
        )
        cwd = str(self.work_dir)

        # 1. Canonical path overwrite on relative and `..` paths for read & write!
        rel_read = guard.evaluate_pretool_hook(_hook_payload("read_file", {"Path": "notes.txt"}, cwd), config=cfg)
        self.assertEqual(rel_read, {"decision": "allow", "overwrite": {"Path": str(self.work_dir / "notes.txt")}})

        dotdot_write = guard.evaluate_pretool_hook(
            _hook_payload("write_file", {"Path": "sub/../clean.txt", "Content": "ok"}, cwd), config=cfg
        )
        self.assertEqual(
            dotdot_write,
            {"decision": "allow", "overwrite": {"Path": str(self.work_dir / "clean.txt")}},
        )

        # 2. Real AGY non-path args (Target in edit_file, FullPath in find_by_name, NodePaths in view_code_item) allowed,
        # while unexpected path-like keys & .git writes are DENIED!
        self.assertEqual(
            guard.evaluate_pretool_hook(
                _hook_payload(
                    "edit_file",
                    {"Path": str(self.work_dir / "notes.txt"), "Target": "workspace", "Replacement": "ws"},
                    cwd,
                ),
                config=cfg,
            )["decision"],
            "allow",
        )
        self.assertEqual(
            guard.evaluate_pretool_hook(
                _hook_payload("find_by_name", {"SearchDirectory": cwd, "FullPath": True}, cwd), config=cfg
            )["decision"],
            "allow",
        )
        self.assertEqual(
            guard.evaluate_pretool_hook(
                _hook_payload(
                    "view_code_item",
                    {"File": str(self.work_dir / "notes.txt"), "NodePaths": ["Foo.bar"]},
                    cwd,
                ),
                config=cfg,
            )["decision"],
            "allow",
        )
        self.assertEqual(
            guard.evaluate_pretool_hook(
                _hook_payload("view_code_item", {"File": str(self.outside_file)}, cwd), config=cfg
            )["decision"],
            "deny",
        )
        self.assertEqual(
            guard.evaluate_pretool_hook(
                _hook_payload(
                    "write_file",
                    {"Path": str(self.work_dir / "notes.txt"), "DestPath": str(self.outside_file)},
                    cwd,
                ),
                config=cfg,
            )["decision"],
            "deny",
        )
        self.assertEqual(
            guard.evaluate_pretool_hook(
                _hook_payload("write_file", {"Path": str(self.work_dir / ".git" / "config")}, cwd), config=cfg
            )["decision"],
            "deny",
        )

        # 3. Parallel active_execution blocks outer read_file/write_file/run_command (closes symlink TOCTOU)!
        rec, key, mp, _ap, _lp = rw.load_and_verify_workspace(self.storage, "rws-guard-1", verify_readonly_snapshot=False)
        rec["active_execution"] = {"run_id": "run-parallel-1", "owner_process": ident}
        rw._sign_and_write_manifest(mp, rec, key)
        for tool, args in (
            ("read_file", {"Path": str(self.work_dir / "notes.txt")}),
            ("write_file", {"Path": str(self.work_dir / "x.txt")}),
            ("run_command", {"CommandLine": "echo hi"}),
        ):
            res_busy = guard.evaluate_pretool_hook(_hook_payload(tool, args, cwd), config=cfg)
            self.assertEqual(res_busy["decision"], "deny", tool)
            self.assertIn("active", res_busy["reason"])
        # UI-only tool still allowed while execution is active.
        self.assertEqual(
            guard.evaluate_pretool_hook(_hook_payload("update_steps", {}, cwd), config=cfg)["decision"],
            "allow",
        )
        rec["active_execution"] = None
        rw._sign_and_write_manifest(mp, rec, key)

        # 4. Mid-session hooks.json modification detected immediately via hook_fingerprint!
        orig_hooks = self.valid_hooks_path.read_text(encoding="utf-8")
        try:
            self.valid_hooks_path.write_text(orig_hooks + "\n", encoding="utf-8")
            tampered = guard.evaluate_pretool_hook(
                _hook_payload("read_file", {"Path": str(self.work_dir / "notes.txt")}, cwd), config=cfg
            )
            self.assertEqual(tampered["decision"], "deny")
            self.assertIn("changed mid-session", tampered["reason"])
        finally:
            self.valid_hooks_path.write_text(orig_hooks, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
