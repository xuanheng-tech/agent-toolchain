from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
import shlex
import socket
import sys
import tempfile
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
        self.assertEqual(
            captured_delegations[-1][0],
            [str(fake_ws_bin), "--path", str(self.root.resolve()), "--client-id", "agy", "--session-id", "wt-s1", "--", str(fake_agy_wt)],
        )

        cfg_wc_can = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_worktree_bin=fake_agy_wt,
            worktree_session_bin=fake_ws_bin,
            wc_describe_runner=lambda _p: {"code": "WRITER_SESSION_DESCRIBED", "role": "canonical", "canonical_protected": True},
        )
        with self.assertRaises(session_cli.SessionError) as ctx_wt_can:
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

        # 5. Live research-workspace AGY launch E2E: proxy env, 0400 --settings, /proc lineage guard, cleanup!
        probe_out = self.root / "agy_probe.json"
        stub_agy = self.root / "stub-agy"
        stub_agy.write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, socket, stat, sys\n"
            f"sys.path.insert(0, {str(SRC)!r})\n"
            "from agent_toolchain import research_guard as guard, research_workspace as rw\n"
            "args = sys.argv[1:]\n"
            "settings_path = pathlib.Path(args[args.index('--settings') + 1])\n"
            "settings_mode = stat.S_IMODE(settings_path.lstat().st_mode)\n"
            "settings_data = json.loads(settings_path.read_text(encoding='utf-8'))\n"
            f"storage = rw.StorageConfig(state_root=pathlib.Path({str(self.state_root)!r}), data_root=pathlib.Path({str(self.data_root)!r}))\n"
            "gcfg = guard.GuardConfig(storage=storage)\n"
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
            "    'settings_mode': settings_mode,\n"
            "    'settings_data': settings_data,\n"
            "    'http_proxy': os.environ.get('HTTP_PROXY'),\n"
            "    'agy_bin_env': os.environ.get('AGY_BIN'),\n"
            "    'agent_session_mode_env': os.environ.get('AGENT_SESSION_MODE'),\n"
            "    'deny_outside': deny_outside,\n"
            "    'allow_inside': allow_inside,\n"
            "    'proxy_deny': proxy_deny,\n"
            "}))\n",
            encoding="utf-8",
        )
        os.chmod(stub_agy, 0o755)

        # Dummy closed upstream port (disallowed host must 403 before touching upstream).
        dummy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dummy_sock.bind(("127.0.0.1", 0))
        unused_port = int(dummy_sock.getsockname()[1])
        dummy_sock.close()

        cfg_live = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_bin=stub_agy,
            expected_exe_realpath=os.path.realpath(sys.executable),
            upstream_model_proxy=("127.0.0.1", unused_port),
        )
        with mock.patch.dict(os.environ, {"AGY_BIN": "/bin/false"}, clear=False):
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
        self.assertEqual(obs["settings_data"], {"allowNonWorkspaceAccess": False})
        self.assertIsNone(obs["agy_bin_env"])
        self.assertIsNone(obs["agent_session_mode_env"])
        self.assertTrue(obs["http_proxy"].startswith("http://127.0.0.1:"))
        self.assertEqual(obs["deny_outside"]["decision"], "deny")
        self.assertEqual(obs["allow_inside"]["decision"], "allow")
        self.assertIn("403 Forbidden", obs["proxy_deny"])
        self.assertIn("MODEL_PROXY_HOST_FORBIDDEN", obs["proxy_deny"])

        # Session record MUST be cleaned up after exit!
        self.assertFalse((self.state_root / "sessions" / "sess-live-e2e.json").exists())

        # 6. Mode upgrade attempt from inside active Research Workspace session is refused!
        self._bind_current_process_session("sess-no-upgrade")
        with self.assertRaises(session_cli.SessionError) as ctx_upg:
            session_cli.run_session(
                mode="managed-worktree", client="agy", path=self.root, config=cfg_linked
            )
        self.assertEqual(ctx_upg.exception.code, "MODE_UPGRADE_FORBIDDEN")


if __name__ == "__main__":
    unittest.main()
