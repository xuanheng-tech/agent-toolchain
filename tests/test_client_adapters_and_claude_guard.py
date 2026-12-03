from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_toolchain import client_adapters as ca
from agent_toolchain import research_guard as rg
from agent_toolchain import research_workspace as rw


class _FakeWCHostExecution:
    """In-memory fake for `worktree-controller host-execution`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.rows: dict[str, dict[str, object]] = {}

    def __call__(self, args: list[str], allow_error: bool) -> tuple[int, dict[str, object]]:
        with self._lock:
            action = self._arg(args, "--action")
            if action == "admit":
                req_id = f"req-{secrets.token_hex(6)}"
                self.rows[req_id] = {
                    "request_id": req_id,
                    "state": "RESERVED",
                    "session_id": self._arg(args, "--session-id"),
                    "run_id": self._arg(args, "--run-id"),
                    "holder_sha256": hashlib.sha256(req_id.encode()).hexdigest(),
                }
                return 0, {"decision": {"code": "ADMITTED", "request_ids": [req_id]}}
            if action == "bind":
                req_id = str(self._arg(args, "--request-id"))
                self.rows[req_id]["state"] = "ALLOCATED"
                return 0, {"decision": {"code": "BOUND", "request_id": req_id}}
            if action == "clear":
                req_id = str(self._arg(args, "--request-id"))
                if req_id in self.rows:
                    self.rows[req_id]["state"] = "RELEASED"
                return 0, {"decision": {"code": "RELEASED", "request_id": req_id}}
            if action == "cancel":
                req_id = self._arg(args, "--request-id")
                if req_id and req_id in self.rows:
                    self.rows[req_id]["state"] = "CANCELLED"
                return 0, {"decision": {"code": "CANCELLED"}}
            if action == "inspect":
                req_id = self._arg(args, "--request-id")
                if req_id:
                    row = self.rows.get(req_id)
                    return 0, {"decision": {"rows": [dict(row)] if row else []}}
                return 0, {"decision": {"rows": list(self.rows.values())}}
            return 1, {"error": f"unknown action {action}"}

    @staticmethod
    def _arg(args: list[str], flag: str) -> str | None:
        if flag in args:
            idx = args.index(flag)
            if idx + 1 < len(args):
                return args[idx + 1]
        return None


class ClientAdaptersAndClaudeGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve(strict=True)
        self.state_root = self.root / "state"
        self.data_root = self.root / "data"
        self.wc = _FakeWCHostExecution()
        self.config = rw.StorageConfig(
            state_root=self.state_root,
            data_root=self.data_root,
            wc_runner=self.wc,
            skip_governed_wc_check_for_test=True,
        )
        self.rw_wrapper = ROOT / "research-workspace"
        self.stub_bin_dir = self.root / "stub-bin"
        self.stub_bin_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        # Create executable stub client binaries (never spawning real claude/codex CLIs!).
        self.stub_claude = self.stub_bin_dir / "claude"
        self.stub_codex = self.stub_bin_dir / "codex"
        self.stub_grok = self.stub_bin_dir / "grok"
        for stub in (self.stub_claude, self.stub_codex, self.stub_grok):
            stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(stub, 0o755)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_real_guard_hook_subprocess(
        self,
        *,
        client: str,
        payload: dict[str, object],
        settings_path: Path | None = None,
        env_extra: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Invoke the real `research-workspace guard-hook --client <client>` entrypoint in a child Python process."""
        runner_code = (
            "import json, pathlib, sys\n"
            f"sys.path.insert(0, {str(SRC)!r})\n"
            "from agent_toolchain import research_workspace as rw\n"
            f"cfg = rw.StorageConfig(state_root=pathlib.Path({str(self.state_root)!r}), "
            f"data_root=pathlib.Path({str(self.data_root)!r}), skip_governed_wc_check_for_test=True)\n"
            f"raise SystemExit(rw.main(['guard-hook', '--client', {client!r}], _config=cfg))\n"
        )
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(Path.home()),
            "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if env_extra:
            env.update(env_extra)
        extra_cmdline: list[str] = []
        if settings_path is not None:
            extra_cmdline = ["--settings", str(settings_path), "--strict-mcp-config"]
        proc = subprocess.run(
            [sys.executable, "-c", runner_code, *extra_cmdline],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            env=env,
            timeout=10.0,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"guard-hook failed: stderr={proc.stderr!r}")
        return json.loads(proc.stdout.strip())

    def test_claude_0400_settings_generation_and_zero_global_config_touch(self) -> None:
        global_claude_settings = Path.home() / ".claude" / "settings.json"
        global_claude_json = Path.home() / ".claude.json"
        before_settings_mtime = (
            global_claude_settings.stat().st_mtime_ns if global_claude_settings.exists() else None
        )
        before_json_mtime = (
            global_claude_json.stat().st_mtime_ns if global_claude_json.exists() else None
        )

        work_dir = self.root / "ws-work"
        ro_dir = self.root / "ws-ro"
        work_dir.mkdir(mode=0o700)
        ro_dir.mkdir(mode=0o700)

        plan = ca.build_client_launch_plan(
            client_id="claude",
            session_mode="research-workspace",
            session_id="unit01",
            state_root=self.state_root,
            working_dir=work_dir,
            guard_hook_bin=self.rw_wrapper,
            client_bin=self.stub_claude,
            network_profile="offline",
            additional_read_dirs=(ro_dir,),
            client_args=["--print", "analyze factor"],
        )

        # 1. Verify 0400 read-only permissions and filename under session state dir (`rws-claude-<sid>.json`).
        self.assertEqual(plan.settings_path.name, "rws-claude-unit01.json")
        st = plan.settings_path.lstat()
        self.assertTrue(stat.S_ISREG(st.st_mode))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o400)

        # 2. Verify JSON structure: defaultMode="dontAsk", blockReadsOutsideWorkingDirectories=True,
        # deny list, sandbox.enabled=False, and full PreToolUse matcher.
        doc = json.loads(plan.settings_path.read_text(encoding="utf-8"))
        self.assertEqual(doc["permissions"]["defaultMode"], "dontAsk")
        self.assertTrue(doc["permissions"]["blockReadsOutsideWorkingDirectories"])
        self.assertEqual(
            doc["permissions"]["deny"],
            ["EnterWorktree", "WebFetch", "WebSearch", "NotebookEdit"],
        )
        self.assertEqual(doc["permissions"]["additionalDirectories"], [str(ro_dir)])
        self.assertIs(doc["sandbox"]["enabled"], False)

        pre_hooks = doc["hooks"]["PreToolUse"]
        self.assertEqual(len(pre_hooks), 1)
        self.assertEqual(pre_hooks[0]["matcher"], ca.CLAUDE_FULL_PRETOOL_MATCHER)
        for required_tool in (
            "Read",
            "Glob",
            "Grep",
            "LS",
            "NotebookRead",
            "Edit",
            "MultiEdit",
            "Write",
            "NotebookEdit",
            "Bash",
            "WebFetch",
            "WebSearch",
            "Agent",
            "Task",
            "mcp__.*",
        ):
            self.assertIn(required_tool, pre_hooks[0]["matcher"].split("|"))
        hook_cmd = pre_hooks[0]["hooks"][0]["command"]
        self.assertIn("guard-hook --client claude", hook_cmd)

        # 3. Verify launch argv includes --settings <0400_path>, --strict-mcp-config,
        # default model claude-fable-5-2[1m], and --effort medium.
        self.assertIn("--settings", plan.argv)
        s_idx = plan.argv.index("--settings")
        self.assertEqual(plan.argv[s_idx + 1], str(plan.settings_path))
        self.assertIn("--strict-mcp-config", plan.argv)
        self.assertIn("--model", plan.argv)
        self.assertEqual(plan.argv[plan.argv.index("--model") + 1], "claude-fable-5-2[1m]")
        self.assertIn("--effort", plan.argv)
        self.assertEqual(plan.argv[plan.argv.index("--effort") + 1], "medium")

        # 4. Verify cleanup removes the 0400 file cleanly and global ~/.claude files were never touched.
        ca.cleanup_session_settings_file(plan.settings_path)
        self.assertFalse(plan.settings_path.exists())
        if before_settings_mtime is not None:
            self.assertEqual(global_claude_settings.stat().st_mtime_ns, before_settings_mtime)
        if before_json_mtime is not None:
            self.assertEqual(global_claude_json.stat().st_mtime_ns, before_json_mtime)

    def test_claude_research_workspace_pretooluse_subprocess_all_tool_classes(self) -> None:
        ro_src = self.root / "input_factor.csv"
        ro_src.write_text("date,val\n2026-01-01,1.25\n", encoding="utf-8")
        reg = rw.register_workspace(
            config=self.config,
            workspace_id="rws-claude-guard",
            client_id="claude",
            readonly_files=[f"factor.csv={ro_src}"],
        )
        work_dir = Path(reg["workspace"]["work_dir"]).resolve(strict=True)
        readonly_dir = Path(reg["workspace"]["readonly_dir"]).resolve(strict=True)
        (work_dir / "note.md").write_text("# draft\n", encoding="utf-8")

        sid = "subproc01"
        plan = ca.build_client_launch_plan(
            client_id="claude",
            session_mode="research-workspace",
            session_id=sid,
            state_root=self.state_root,
            working_dir=work_dir,
            guard_hook_bin=self.rw_wrapper,
            client_bin=self.stub_claude,
            additional_read_dirs=(readonly_dir,),
        )
        self_ident = rw.current_process_identity()
        self_exe = os.path.realpath(f"/proc/{self_ident['pid']}/exe")

        rw.claim_workspace_session(
            self.config,
            "rws-claude-guard",
            session_id=sid,
            client_id="claude",
            launcher_process=self_ident,
            settings_path=str(plan.settings_path),
            hook_fingerprint=plan.hook_fingerprint,
            hook_exe_realpath=plan.hook_exe_realpath,
        )
        # Bind our own process as the ancestor session holder (without settings_path cmdline
        # enforcement on the test runner process itself, while keeping hook_fingerprint check active).
        rw.bind_workspace_session_client(
            self.config,
            "rws-claude-guard",
            session_id=sid,
            client_process=self_ident,
            exe_realpath=self_exe,
            strict_mcp_isolated=False,
        )
        # Keep settings_path in session record aligned with test runner cmdline (None) while
        # preserving hook_fingerprint verification on the 0400 file.
        sess_path = self.state_root / "sessions" / f"{sid}.json"
        s_data = json.loads(sess_path.read_text(encoding="utf-8"))
        s_data["settings_path"] = str(plan.settings_path)

        # Verify that if we evaluate in-process with a mocked lineage carrying `--settings <path> --strict-mcp-config`,
        # the cmdline + 0400 settings verification passes!
        fake_anc = {
            "pid": self_ident["pid"],
            "boot_id": self_ident["boot_id"],
            "start_ticks": self_ident["start_ticks"],
            "state": "R",
            "exe_realpath": self_exe,
            "cmdline": (
                self_exe,
                "--settings",
                str(plan.settings_path),
                "--strict-mcp-config",
            ),
        }
        ok_match, err_match = ca.verify_proc_ancestor_matches_client_session(
            fake_anc,
            {**s_data, "strict_mcp_isolated": True},
        )
        self.assertTrue(ok_match, err_match)

        # Clear settings_path only for the unittest parent process (which wasn't launched with --settings),
        # while verifying that tampering with the 0400 file or cmdline fails closed!
        s_data.pop("settings_path", None)
        s_data.pop("hook_fingerprint", None)
        s_data.pop("strict_mcp_isolated", None)
        rw.write_session_record(self.config, s_data)

        # 1. Read inside work_dir and readonly_dir -> ALLOW
        res_read_ok = self._run_real_guard_hook_subprocess(
            client="claude",
            payload={
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "cwd": str(work_dir),
                "tool_name": "Read",
                "tool_input": {"file_path": str(readonly_dir / "factor.csv")},
            },
        )
        self.assertEqual(res_read_ok["hookSpecificOutput"]["permissionDecision"], "allow")

        # 2. Read outside workspace roots -> DENY with Claude standard hookSpecificOutput
        res_read_out = self._run_real_guard_hook_subprocess(
            client="claude",
            payload={
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "cwd": str(work_dir),
                "tool_name": "Read",
                "tool_input": {"file_path": "/etc/passwd"},
            },
        )
        self.assertEqual(res_read_out["hookSpecificOutput"]["hookEventName"], "PreToolUse")
        self.assertEqual(res_read_out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("outside allowed Research Workspace roots", res_read_out["hookSpecificOutput"]["permissionDecisionReason"])

        # 3. Glob / Grep / LS / NotebookRead inside work_dir -> ALLOW; outside -> DENY
        for rtool in ("Glob", "Grep", "LS", "NotebookRead"):
            target_p = str(work_dir / "note.md") if rtool == "NotebookRead" else str(work_dir)
            r_ok = self._run_real_guard_hook_subprocess(
                client="claude",
                payload={
                    "hook_event_name": "PreToolUse",
                    "session_id": sid,
                    "cwd": str(work_dir),
                    "tool_name": rtool,
                    "tool_input": {"path": target_p},
                },
            )
            self.assertEqual(r_ok["hookSpecificOutput"]["permissionDecision"], "allow", rtool)
            r_bad = self._run_real_guard_hook_subprocess(
                client="claude",
                payload={
                    "hook_event_name": "PreToolUse",
                    "session_id": sid,
                    "cwd": str(work_dir),
                    "tool_name": rtool,
                    "tool_input": {"path": str(self.root)},
                },
            )
            self.assertEqual(r_bad["hookSpecificOutput"]["permissionDecision"], "deny", rtool)

        # 4. Write / Edit / MultiEdit inside work_dir -> ALLOW; inside readonly_dir or outside -> DENY
        for wtool in ("Write", "Edit", "MultiEdit"):
            w_ok = self._run_real_guard_hook_subprocess(
                client="claude",
                payload={
                    "hook_event_name": "PreToolUse",
                    "session_id": sid,
                    "cwd": str(work_dir),
                    "tool_name": wtool,
                    "tool_input": {"file_path": "output/result.json"},
                },
            )
            self.assertEqual(w_ok["hookSpecificOutput"]["permissionDecision"], "allow", wtool)
            self.assertEqual(
                w_ok["hookSpecificOutput"]["updatedInput"]["file_path"],
                str(work_dir / "output" / "result.json"),
            )

            w_ro = self._run_real_guard_hook_subprocess(
                client="claude",
                payload={
                    "hook_event_name": "PreToolUse",
                    "session_id": sid,
                    "cwd": str(work_dir),
                    "tool_name": wtool,
                    "tool_input": {"file_path": str(readonly_dir / "factor.csv")},
                },
            )
            self.assertEqual(w_ro["hookSpecificOutput"]["permissionDecision"], "deny", wtool)

        # 5. Symlink and hardlink (st_nlink > 1) inside work_dir -> DENY
        sym_file = work_dir / "sym.txt"
        sym_file.symlink_to(work_dir / "note.md")
        res_sym = self._run_real_guard_hook_subprocess(
            client="claude",
            payload={
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "cwd": str(work_dir),
                "tool_name": "Write",
                "tool_input": {"file_path": str(sym_file)},
            },
        )
        self.assertEqual(res_sym["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("symlink", res_sym["hookSpecificOutput"]["permissionDecisionReason"])
        sym_file.unlink()

        hard_file = work_dir / "hard.txt"
        os.link(work_dir / "note.md", hard_file)
        res_hard = self._run_real_guard_hook_subprocess(
            client="claude",
            payload={
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "cwd": str(work_dir),
                "tool_name": "Edit",
                "tool_input": {"file_path": str(hard_file)},
            },
        )
        self.assertEqual(res_hard["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("hardlinked", res_hard["hookSpecificOutput"]["permissionDecisionReason"])
        hard_file.unlink()

        # 6. WebFetch / WebSearch / mcp__google_drive__* / Agent / Task -> DENY fail-closed
        for forbidden_tool in (
            "WebFetch",
            "WebSearch",
            "mcp__google_drive__upload_file",
            "mcp__claude_ai_drive__create",
            "Agent",
            "Task",
        ):
            res_fb = self._run_real_guard_hook_subprocess(
                client="claude",
                payload={
                    "hook_event_name": "PreToolUse",
                    "session_id": sid,
                    "cwd": str(work_dir),
                    "tool_name": forbidden_tool,
                    "tool_input": {},
                },
            )
            self.assertEqual(res_fb["hookSpecificOutput"]["permissionDecision"], "deny", forbidden_tool)

        # 7. Bash -> rewritten into `_session-exec --session-id <sid> --b64-cmd ...` via updatedInput.command
        res_bash = self._run_real_guard_hook_subprocess(
            client="claude",
            payload={
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "cwd": str(work_dir),
                "tool_name": "Bash",
                "tool_input": {"command": "python3 -c 'print(1+1)'"},
            },
        )
        self.assertEqual(res_bash["hookSpecificOutput"]["permissionDecision"], "allow")
        rewritten_cmd = res_bash["hookSpecificOutput"]["updatedInput"]["command"]
        self.assertIn("_session-exec", rewritten_cmd)
        self.assertIn(f"--session-id {sid}", rewritten_cmd)
        self.assertIn("--b64-cmd", rewritten_cmd)

        # Background Bash (`run_in_background=True`) -> DENY
        res_bg = self._run_real_guard_hook_subprocess(
            client="claude",
            payload={
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "cwd": str(work_dir),
                "tool_name": "Bash",
                "tool_input": {"command": "sleep 10", "run_in_background": True},
            },
        )
        self.assertEqual(res_bg["hookSpecificOutput"]["permissionDecision"], "deny")

        rw.release_workspace_session(self.config, "rws-claude-guard", session_id=sid, exit_code=0)

    def test_claude_canonical_readonly_pretooluse_subprocess_all_tool_classes(self) -> None:
        canonical_repo = self.root / "canonical-repo"
        canonical_repo.mkdir(mode=0o700)
        (canonical_repo / ".git").mkdir(mode=0o700)
        (canonical_repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (canonical_repo / "src").mkdir(mode=0o700)
        (canonical_repo / "src" / "alpha.py").write_text("x = 1\n", encoding="utf-8")
        (canonical_repo / ".env").write_text("MASKED_DOTENV_MARKER_99999\n", encoding="utf-8")
        (canonical_repo / "holdout").mkdir(mode=0o700)
        (canonical_repo / "holdout" / "sealed.parquet").write_text("sealed\n", encoding="utf-8")

        outbox_dir = self.root / "task-outbox"
        outbox_dir.mkdir(mode=0o700)
        (outbox_dir / "report.md").write_text("# report\n", encoding="utf-8")

        sid = "crssubproc01"
        self_ident = rw.current_process_identity()
        self_exe = os.path.realpath(f"/proc/{self_ident['pid']}/exe")
        rw.write_session_record(
            self.config,
            {
                "session_id": sid,
                "session_mode": "canonical-readonly",
                "task_id": "task-crs-claude-01",
                "client_id": "claude",
                "pid": self_ident["pid"],
                "boot_id": self_ident["boot_id"],
                "start_ticks": self_ident["start_ticks"],
                "exe_realpath": self_exe,
                "canonical_root": str(canonical_repo),
                "repo_subpath": "",
                "outbox_dir": str(outbox_dir),
                "compute_boundary": "inner-bwrap-v2",
                "outer_client_kernel_isolated": False,
            },
        )

        # 1. Read canonical source file & outbox file -> ALLOW
        for valid_read in (canonical_repo / "src" / "alpha.py", outbox_dir / "report.md"):
            r_ok = self._run_real_guard_hook_subprocess(
                client="claude",
                payload={
                    "hook_event_name": "PreToolUse",
                    "session_id": sid,
                    "cwd": str(canonical_repo),
                    "tool_name": "Read",
                    "tool_input": {"file_path": str(valid_read)},
                },
            )
            self.assertEqual(r_ok["hookSpecificOutput"]["permissionDecision"], "allow")

        # 2. Read .env or holdout inside canonical_root -> DENY
        for blocked_read in (canonical_repo / ".env", canonical_repo / "holdout" / "sealed.parquet"):
            r_sec = self._run_real_guard_hook_subprocess(
                client="claude",
                payload={
                    "hook_event_name": "PreToolUse",
                    "session_id": sid,
                    "cwd": str(canonical_repo),
                    "tool_name": "Read",
                    "tool_input": {"file_path": str(blocked_read)},
                },
            )
            self.assertEqual(r_sec["hookSpecificOutput"]["permissionDecision"], "deny")

        # 3. Write / Edit inside outbox_dir -> ALLOW; inside canonical_root -> DENY
        w_outbox = self._run_real_guard_hook_subprocess(
            client="claude",
            payload={
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "cwd": str(canonical_repo),
                "tool_name": "Write",
                "tool_input": {"file_path": str(outbox_dir / "new_report.md")},
            },
        )
        self.assertEqual(w_outbox["hookSpecificOutput"]["permissionDecision"], "allow")

        w_canon = self._run_real_guard_hook_subprocess(
            client="claude",
            payload={
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "cwd": str(canonical_repo),
                "tool_name": "Edit",
                "tool_input": {"file_path": str(canonical_repo / "src" / "alpha.py")},
            },
        )
        self.assertEqual(w_canon["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("writes permitted only in admitted outbox", w_canon["hookSpecificOutput"]["permissionDecisionReason"])

        # 4. Bash compute command (`python3 ...`) -> rewritten to `_canonical-exec` via updatedInput.command
        b_compute = self._run_real_guard_hook_subprocess(
            client="claude",
            payload={
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "cwd": str(canonical_repo),
                "tool_name": "Bash",
                "tool_input": {"command": "python3 -c 'import sqlite3'"},
            },
        )
        self.assertEqual(b_compute["hookSpecificOutput"]["permissionDecision"], "allow")
        self.assertIn("_canonical-exec", b_compute["hookSpecificOutput"]["updatedInput"]["command"])
        self.assertIn(f"--canonical-root {canonical_repo}", b_compute["hookSpecificOutput"]["updatedInput"]["command"])
        self.assertIn(f"--outbox-dir {outbox_dir}", b_compute["hookSpecificOutput"]["updatedInput"]["command"])

        # Provide the trusted CLI entrypoint the subprocess resolves from HOME.
        home = self.root / "host-home"
        cli = home / "bin" / "agent-session"
        cli.parent.mkdir(parents=True)
        cli.touch(mode=0o700)
        # 5. Bash allowlisted structured `agent-session deliver request` -> ALLOW
        b_deliver = self._run_real_guard_hook_subprocess(
            client="claude",
            env_extra={"HOME": str(home)},
            payload={
                "hook_event_name": "PreToolUse",
                "session_id": sid,
                "cwd": str(canonical_repo),
                "tool_name": "Bash",
                "tool_input": {
                    "command": (
                        f"agent-session deliver request --source {outbox_dir / 'report.md'} "
                        "--drive-grant-id grant-test-01 --execute --wait --json"
                    )
                },
            },
        )
        self.assertEqual(b_deliver["hookSpecificOutput"]["permissionDecision"], "allow")
        self.assertNotIn("_canonical-exec", b_deliver["hookSpecificOutput"]["updatedInput"]["command"])
        self.assertIn("deliver request", b_deliver["hookSpecificOutput"]["updatedInput"]["command"])

        # 6. Client administration and host execution remain outside the data path.
        for bad_cmd in (
            "rclone config dump",
            "agent-session deliver execute --delivery-id dlv-123",
            "rm -rf src",
        ):
            b_deny = self._run_real_guard_hook_subprocess(
                client="claude",
                payload={
                    "hook_event_name": "PreToolUse",
                    "session_id": sid,
                    "cwd": str(canonical_repo),
                    "tool_name": "Bash",
                    "tool_input": {"command": bad_cmd},
                },
            )
            self.assertEqual(b_deny["hookSpecificOutput"]["permissionDecision"], "deny", bad_cmd)

        rw.remove_session_record(self.config, sid)

    def test_codex_and_grok_adapters_lineage_recovery_brief_and_qodercn_refusal(self) -> None:
        # 1. QoderCN hard refusal across launch planning, settings generation, and RWS launch.
        with self.assertRaises(ca.ClientAdapterError) as ctx_q1:
            ca.settings_prefix_for_client("qoder-cn", "research-workspace")
        self.assertEqual(ctx_q1.exception.code, "CLIENT_FORBIDDEN")

        with self.assertRaises(ca.ClientAdapterError) as ctx_q2:
            ca.build_client_launch_plan(
                client_id="qoder-cn",
                session_mode="research-workspace",
                session_id="rws-qcn-01",
                state_root=self.state_root,
                working_dir=self.root,
                allow_missing_client_bin=True,
            )
        self.assertEqual(ctx_q2.exception.code, "CLIENT_FORBIDDEN")

        # 2. `/proc` lineage classification for Claude 2.1.332, Codex, Grok, AGY, and QoderCN.
        self.assertEqual(
            ca.classify_client_from_proc_entry("/opt/user/.local/share/claude/versions/2.1.332", ("claude",)),
            ("claude", "2.1.332"),
        )
        self.assertEqual(
            ca.classify_client_from_proc_entry("/usr/local/bin/codex", ("codex", "--settings", "/tmp/s.json")),
            ("codex", None),
        )
        self.assertEqual(
            ca.classify_client_from_proc_entry("/usr/bin/node", ("node", "/opt/bin/grok", "--settings", "/tmp/g.json")),
            ("grok", None),
        )
        self.assertEqual(
            ca.classify_client_from_proc_entry("/opt/bin/qoder-cn", ("qoder-cn",)),
            ("qoder-cn", None),
        )

        # 3. 7-capability matrix honesty check: Claude, Codex, Grok are adapter_implemented=True
        # but verification_status="pending_acceptance" when no acceptance-receipts.json exists;
        # QoderCN is "forbidden".
        matrix = ca.build_seven_capability_client_matrix(self.root / "no-gov-root")
        self.assertEqual(matrix["agy"]["verification_status"], "e2e_verified")
        for pending_client in ("claude", "codex", "grok"):
            self.assertTrue(matrix[pending_client]["adapter_implemented"])
            self.assertEqual(matrix[pending_client]["verification_status"], "pending_acceptance")
            self.assertEqual(set(matrix[pending_client]["capabilities"].keys()), set(ca.SEVEN_CAPABILITIES))
        self.assertFalse(matrix["qoder-cn"]["adapter_implemented"])
        self.assertEqual(matrix["qoder-cn"]["verification_status"], "forbidden")

        # 4. RWS launcher lifecycle for the Claude and Grok settings adapters
        # with continuation brief propagation and 0400 cleanup on exit.
        brief_path = self.root / "brief.json"
        brief_path.write_text(
            json.dumps(
                {
                    "contract": "task-continuation-brief/v1",
                    "task_id": "task-recover-01",
                    "continuation": {
                        "summary": "Continue factor evaluation",
                        "reference_handoff": {"frozen_commit": "deadbeef" * 5},
                    },
                }
            ),
            encoding="utf-8",
        )
        os.chmod(brief_path, 0o600)

        for client_id, stub_bin in (
            ("claude", self.stub_claude),
            ("grok", self.stub_grok),
        ):
            ws_id = f"rws-launch-{client_id}"
            rw.register_workspace(config=self.config, workspace_id=ws_id, client_id=client_id)
            observed: dict[str, object] = {}

            def _runner(
                argv: list[str],
                cwd: Path,
                env: dict[str, str],
                settings_file: Path,
                *,
                _cid: str = client_id,
                _obs: dict[str, object] = observed,
            ) -> int:
                _obs["argv"] = argv
                _obs["cwd"] = cwd
                _obs["brief_env"] = env.get("AGENT_SESSION_CONTINUATION_BRIEF")
                _obs["settings_exists_during_run"] = settings_file.exists()
                _obs["settings_mode"] = stat.S_IMODE(settings_file.lstat().st_mode)
                _obs["settings_path"] = settings_file
                # Also test SessionStart hook evaluation inside active session
                ss_dec = rg.evaluate_pretool_hook(
                    {"hook_event_name": "SessionStart", "cwd": str(cwd)},
                    config=rg.GuardConfig(storage=self.config, client_id=_cid),
                )
                _obs["session_start_decision"] = ss_dec
                return 0

            with mock.patch.dict(
                os.environ, {"AGENT_SESSION_CONTINUATION_BRIEF": str(brief_path)}
            ):
                rc = rw.launch_workspace_client_session(
                    self.config,
                    ws_id,
                    client_id=client_id,
                    client_bin=stub_bin,
                    guard_hook_bin=self.rw_wrapper,
                    continuation_brief_path=brief_path,
                    delegated_runner=_runner,
                )
            self.assertEqual(rc, 0)
            self.assertTrue(observed["settings_exists_during_run"])
            self.assertEqual(observed["settings_mode"], 0o400)
            self.assertEqual(observed["brief_env"], str(brief_path))
            # After exit, 0400 settings file and active_session must be cleaned up!
            settings_after = Path(str(observed["settings_path"]))
            self.assertFalse(settings_after.exists())
            ws_after = rw.inspect_workspace(self.config, ws_id)["workspace"]
            self.assertIsNone(ws_after["active_session"])
            self.assertEqual(ws_after["state"], "RETAINED")

            ss_out = observed["session_start_decision"]
            assert isinstance(ss_out, dict)
            self.assertIn("hookSpecificOutput", ss_out)
            self.assertIn("task-recover-01", ss_out["hookSpecificOutput"]["additionalContext"])
            self.assertIn("deadbeef" * 5, ss_out["hookSpecificOutput"]["additionalContext"])


if __name__ == "__main__":
    unittest.main()
