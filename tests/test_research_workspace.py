from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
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

from agent_toolchain import research_workspace as rw


class _FakeWCHostExecution:
    """Thread-safe in-memory fake for `worktree-controller host-execution`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.rows: dict[str, dict[str, object]] = {}
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], allow_error: bool) -> tuple[int, dict[str, object]]:
        with self._lock:
            self.calls.append(list(args))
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
                self.rows[req_id]["holder_pid"] = int(str(self._arg(args, "--holder-pid")))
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
                sid = self._arg(args, "--session-id")
                rid = self._arg(args, "--run-id")
                matched = [
                    dict(r)
                    for r in self.rows.values()
                    if (sid is None or r.get("session_id") == sid)
                    and (rid is None or r.get("run_id") == rid)
                ]
                return 0, {"decision": {"rows": matched}}
            return 1, {"error": f"unknown action {action}"}

    @staticmethod
    def _arg(args: list[str], flag: str) -> str | None:
        if flag in args:
            idx = args.index(flag)
            if idx + 1 < len(args):
                return args[idx + 1]
        return None


class _FakeRclone:
    """Programmable mock rclone backend simulating Drive folder-tree IDs, overwrites, and MD5 readback."""

    def __init__(self) -> None:
        # Map (remote, parent_folder_id_or_None) -> list of {"Name": str, "ID": str, "IsDir": True}
        self.folder_tree: dict[tuple[str, str | None], list[dict[str, object]]] = {
            ("gdrive:", None): [
                {"Name": "research-out", "Path": "research-out", "IsDir": True, "ID": "folder_id_valid_001"},
                {"Name": "team", "Path": "team", "IsDir": True, "ID": "folder_id_team_parent"},
                {"Name": "dup-parent", "Path": "dup-parent", "IsDir": True, "ID": "dup_parent_1"},
                {"Name": "dup-parent", "Path": "dup-parent", "IsDir": True, "ID": "dup_parent_2"},
                {
                    "Name": "legacy-u3",
                    "Path": "legacy-u3",
                    "IsDir": True,
                    "ID": "1s3iKqVxDbxsiXeGGqJ4r6pu8g6kV5T2G",
                },
            ],
            ("gdrive:", "folder_id_team_parent"): [
                {"Name": "u3-2a-r1", "Path": "u3-2a-r1", "IsDir": True, "ID": "folder_id_valid_002"},
            ],
            ("gdrive:", "dup_parent_1"): [
                {"Name": "child", "Path": "child", "IsDir": True, "ID": "folder_id_child_001"},
            ],
            ("gdrive:", "1s3iKqVxDbxsiXeGGqJ4r6pu8g6kV5T2G"): [
                {"Name": "sub", "Path": "sub", "IsDir": True, "ID": "folder_id_under_protected"},
            ],
        }
        # Map (folder_id, sub_rel) -> {rel_file_path: {"Size": int, "md5": str, "ID": str}}
        self.remote_files: dict[tuple[str, str], dict[str, dict[str, object]]] = {}
        self.copy_calls: list[list[str]] = []
        self.fail_copy_rc: int = 0
        self.corrupt_md5_for: set[str] = set()
        self.drop_upload_for: set[str] = set()
        self.copy_delay_seconds: float = 0.0
        self.copy_started_event: threading.Event | None = None
        self.copy_release_event: threading.Event | None = None

    def set_root_folder_id(self, name: str, new_id: str) -> None:
        for entry in self.folder_tree[("gdrive:", None)]:
            if entry["Name"] == name:
                entry["ID"] = new_id
                return

    def __call__(self, args: list[str]) -> tuple[int, str, str]:
        sub = args[0]
        if sub == "lsjson" and "--dirs-only" in args:
            parent_fid: str | None = None
            if "--drive-root-folder-id" in args:
                parent_fid = args[args.index("--drive-root-folder-id") + 1]
            remote_spec = args[-1]
            items = self.folder_tree.get((remote_spec, parent_fid), [])
            return 0, json.dumps(items), ""

        if sub == "lsjson" and "--files-only" in args:
            fid = args[args.index("--drive-root-folder-id") + 1]
            target = args[-1]
            _remote, sub_rel = target.split(":", 1)
            entries = self.remote_files.get((fid, sub_rel))
            if entries is None:
                return 3, "", "directory not found"
            out = []
            for rel, meta in sorted(entries.items()):
                item: dict[str, object] = {
                    "Path": rel,
                    "Name": Path(rel).name,
                    "IsDir": False,
                    "Size": meta["Size"],
                    "ID": meta["ID"],
                }
                if "--hash" in args:
                    item["Hashes"] = {"md5": meta["md5"]}
                out.append(item)
            return 0, json.dumps(out), ""

        if sub == "copy":
            self.copy_calls.append(list(args))
            if self.copy_started_event is not None:
                self.copy_started_event.set()
            if self.copy_release_event is not None:
                self.copy_release_event.wait(timeout=5.0)
            if self.copy_delay_seconds > 0:
                time.sleep(self.copy_delay_seconds)
            if "--dry-run" in args:
                return 0, "", "dry-run ok"
            fid = args[args.index("--drive-root-folder-id") + 1]
            src_dir = Path(args[-2])
            target = args[-1]
            _remote, sub_rel = target.split(":", 1)
            bucket = self.remote_files.setdefault((fid, sub_rel), {})
            for root, _dirs, files in os.walk(src_dir):
                for fn in sorted(files):
                    fp = Path(root) / fn
                    rel = fp.relative_to(src_dir).as_posix()
                    if rel in self.drop_upload_for:
                        continue
                    data = fp.read_bytes()
                    md5 = (
                        "0" * 32
                        if rel in self.corrupt_md5_for
                        else hashlib.md5(data, usedforsecurity=False).hexdigest()
                    )
                    bucket[rel] = {"Size": len(data), "md5": md5, "ID": f"rem-{secrets.token_hex(4)}"}
            if self.fail_copy_rc != 0:
                return self.fail_copy_rc, "", "simulated partial copy failure"
            return 0, "", "copied ok"

        return 1, "", f"unsupported fake rclone command: {args}"


class ResearchWorkspaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="rws-test-")
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        self.state_root = self.root / "state"
        self.data_root = self.root / "data"
        self.wc = _FakeWCHostExecution()
        self.rclone = _FakeRclone()
        self.config = rw.StorageConfig(
            state_root=self.state_root,
            data_root=self.data_root,
            wc_runner=self.wc,
            rclone_runner=self.rclone,
            skip_governed_wc_check_for_test=True,
        )

    def _init_git_repo(self, path: Path) -> str:
        path.mkdir(parents=True)
        env = dict(
            os.environ,
            GIT_CONFIG_GLOBAL="/dev/null",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_TERMINAL_PROMPT="0",
        )
        for cmd in (
            ["git", "init", "-q", "-b", "main", str(path)],
            ["git", "-C", str(path), "config", "user.name", "Tester"],
            ["git", "-C", str(path), "config", "user.email", "tester@example.invalid"],
        ):
            subprocess.run(cmd, check=True, env=env)
        (path / "src").mkdir()
        (path / "src" / "alpha.py").write_text("VALUE = 42\n", encoding="utf-8")
        (path / "README.md").write_text("# Clean Repo\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(path), "add", "."], check=True, env=env)
        subprocess.run(
            ["git", "-C", str(path), "-c", "commit.gpgsign=false", "commit", "-qm", "init"],
            check=True,
            env=env,
        )
        # Add an untracked .env file in working tree — git-export MUST exclude it!
        (path / ".env").write_text("API_" + "KEY" + "=" + "dummyfixtureval123\n", encoding="utf-8")
        head = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        ).stdout.strip()
        return head

    def test_no_bypass_cli_flags_or_env_overrides(self) -> None:
        parser = rw.build_parser()
        for bad_argv in (
            ["--state-root", "/tmp/x", "inspect", "--workspace-id", "rws-a"],
            ["--state-dir", "/tmp/x", "inspect", "--workspace-id", "rws-a"],
            ["--data-root", "/tmp/x", "inspect", "--workspace-id", "rws-a"],
            ["exec", "--workspace-id", "rws-a", "--bwrap-bin", "/bin/true", "--", "echo", "hi"],
            ["exec", "--workspace-id", "rws-a", "--summary-file", "/tmp/s.json", "--", "echo", "hi"],
            [
                "deliver",
                "--workspace-id",
                "rws-a",
                "--source",
                "out",
                "--destination",
                "gdrive:x",
                "--dry-run",
                "--mark-delivered",
            ],
            ["register", "--workspace-id", "rws-a", "--readonly-mount", "foo=/tmp"],
        ):
            with (
                self.subTest(bad_argv=bad_argv),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as ctx,
            ):
                parser.parse_args(bad_argv)
            self.assertNotEqual(ctx.exception.code, 0)

        # Env overrides MUST NOT redirect authoritative storage roots or bwrap binary.
        expected_state = (
            Path.home() / ".local" / "state" / "agent-toolchain" / "research-workspaces" / "v1"
        ).resolve(strict=False)
        expected_data = (
            Path.home() / ".local" / "share" / "agent-toolchain" / "research-workspaces"
        ).resolve(strict=False)
        with mock.patch.dict(
            os.environ,
            {
                "XDG_STATE_HOME": "/tmp/evil-state",
                "XDG_DATA_HOME": "/tmp/evil-data",
                "RESEARCH_WS_STATE_DIR": "/tmp/evil-ws-state",
                "RESEARCH_WS_DATA_DIR": "/tmp/evil-ws-data",
                "RESEARCH_WS_BWRAP_BIN": "/bin/true",
            },
            clear=False,
        ):
            cfg = rw.StorageConfig()
            self.assertEqual(cfg.state_root, expected_state)
            self.assertEqual(cfg.data_root, expected_data)
            self.assertEqual(cfg.bwrap_bin, Path("/usr/bin/bwrap"))

    def test_hmac_authority_blocks_manifest_tamper_even_with_recomputed_grant_sha(self) -> None:
        rw.register_workspace(config=self.config, workspace_id="rws-hmac-1")
        key_path = self.state_root / ".authority.key"
        self.assertTrue(key_path.is_file())
        self.assertEqual(key_path.lstat().st_mode & 0o777, 0o600)
        self.assertEqual(self.state_root.lstat().st_mode & 0o777, 0o700)

        manifest_path = self.state_root / "workspaces" / "rws-hmac-1" / "manifest.json"
        audit_path = self.state_root / "workspaces" / "rws-hmac-1" / "audit.jsonl"
        orig_raw = manifest_path.read_text(encoding="utf-8")

        # 1. Tamper grant WITHOUT updating grant_sha256 -> GRANT_INTEGRITY_VIOLATION.
        tampered1 = json.loads(orig_raw)
        tampered1["grant"]["network_profile"] = "public-data"
        tampered1["grant"]["allowed_domains"] = ["evil.test"]
        manifest_path.write_text(json.dumps(tampered1, indent=2), encoding="utf-8")
        os.chmod(manifest_path, 0o600)
        with self.assertRaises(rw.WorkspaceError) as ctx1:
            rw.inspect_workspace(self.config, "rws-hmac-1")
        self.assertEqual(ctx1.exception.code, "GRANT_INTEGRITY_VIOLATION")

        # 2. Tamper grant AND recompute grant_sha256 -> STILL REJECTED by grant_mac!
        tampered2 = json.loads(orig_raw)
        tampered2["grant"]["network_profile"] = "public-data"
        tampered2["grant"]["allowed_domains"] = ["evil.test"]
        tampered2["grant_sha256"] = rw.compute_grant_sha256(tampered2["grant"])
        manifest_path.write_text(json.dumps(tampered2, indent=2), encoding="utf-8")
        os.chmod(manifest_path, 0o600)
        with self.assertRaises(rw.WorkspaceError) as ctx2:
            rw.inspect_workspace(self.config, "rws-hmac-1")
        self.assertEqual(ctx2.exception.code, "GRANT_AUTH_INVALID")

        # 3. Restore manifest, tamper audit.jsonl -> AUDIT_INTEGRITY_VIOLATION.
        manifest_path.write_text(orig_raw, encoding="utf-8")
        os.chmod(manifest_path, 0o600)
        self.assertTrue(rw.inspect_workspace(self.config, "rws-hmac-1")["audit_chain_verified"])
        audit_orig = audit_path.read_text(encoding="utf-8")
        entry = json.loads(audit_orig.splitlines()[0])
        entry["client_id"] = "tampered"
        audit_path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
        os.chmod(audit_path, 0o600)
        with self.assertRaises(rw.WorkspaceError) as ctx3:
            rw.inspect_workspace(self.config, "rws-hmac-1")
        self.assertEqual(ctx3.exception.code, "AUDIT_INTEGRITY_VIOLATION")

    def test_audited_readonly_inputs_and_post_register_tamper_detection(self) -> None:
        # Clean single file
        clean_file = self.root / "spec.txt"
        clean_file.write_text("clean specification\n", encoding="utf-8")

        # Clean non-git directory
        clean_dir = self.root / "clean-dir"
        clean_dir.mkdir()
        (clean_dir / "notes.md").write_text("# Notes\n", encoding="utf-8")

        # Git repository with untracked .env
        repo = self.root / "sample-repo"
        commit_oid = self._init_git_repo(repo)

        res = rw.register_workspace(
            config=self.config,
            workspace_id="rws-ro-1",
            readonly_files=[f"spec={clean_file}"],
            readonly_git_exports=[f"code={repo}@HEAD:src"],
            readonly_dirs=[f"docs={clean_dir}"],
        )
        ws = res["workspace"]
        ro_dir = Path(ws["readonly_dir"])
        self.assertEqual(ro_dir.lstat().st_mode & 0o777, 0o500)
        self.assertTrue((ro_dir / "spec").is_file())
        self.assertEqual((ro_dir / "spec").lstat().st_mode & 0o777, 0o400)
        self.assertTrue((ro_dir / "code" / "src" / "alpha.py").is_file())
        self.assertFalse((ro_dir / "code" / ".env").exists())
        self.assertFalse((ro_dir / "code" / ".git").exists())
        self.assertTrue((ro_dir / "docs" / "notes.md").is_file())

        git_meta = [m for m in ws["grant"]["readonly_inputs"] if m["alias"] == "code"][0]
        self.assertEqual(git_meta["commit_oid"], commit_oid)

        # Negative cases: raw git repo via --readonly-dir refused!
        with self.assertRaises(rw.WorkspaceError) as ctx_git:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-bad-gitdir",
                readonly_dirs=[f"raw={repo}"],
            )
        self.assertEqual(ctx_git.exception.code, "RAW_GIT_REPO_MOUNT_REFUSED")

        # Symlink in --readonly-file refused!
        sym_file = self.root / "sym.txt"
        sym_file.symlink_to(clean_file)
        with self.assertRaises(rw.WorkspaceError) as ctx_sym:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-bad-sym",
                readonly_files=[f"sym={sym_file}"],
            )
        self.assertEqual(ctx_sym.exception.code, "READONLY_SYMLINK_REFUSED")

        # Hardlink in --readonly-file refused!
        hard_file = self.root / "hard.txt"
        os.link(clean_file, hard_file)
        with self.assertRaises(rw.WorkspaceError) as ctx_hl:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-bad-hl",
                readonly_files=[f"hl={hard_file}"],
            )
        self.assertEqual(ctx_hl.exception.code, "READONLY_HARDLINK_REFUSED")

        # Secret content in --readonly-file refused!
        secret_file = self.root / "leak.txt"
        secret_file.write_text("-----BEGIN " + "RSA PRIVATE " + "KEY-----\nabc\n", encoding="utf-8")
        with self.assertRaises(rw.WorkspaceError) as ctx_sec:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-bad-sec",
                readonly_files=[f"sec={secret_file}"],
            )
        self.assertEqual(ctx_sec.exception.code, "SENSITIVE_CONTENT_BLOCKED")

        # Symlink inside --readonly-dir refused!
        bad_dir = self.root / "bad-dir"
        bad_dir.mkdir()
        (bad_dir / "link").symlink_to(clean_file)
        with self.assertRaises(rw.WorkspaceError) as ctx_dsym:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-bad-dsym",
                readonly_dirs=[f"d={bad_dir}"],
            )
        self.assertEqual(ctx_dsym.exception.code, "READONLY_SYMLINK_REFUSED")

        # Post-register tamper to materialized readonly file detected before exec/inspect!
        os.chmod(ro_dir, 0o700)
        os.chmod(ro_dir / "spec", 0o600)
        (ro_dir / "spec").write_text("TAMPERED!\n", encoding="utf-8")
        os.chmod(ro_dir / "spec", 0o400)
        os.chmod(ro_dir, 0o500)
        with self.assertRaises(rw.WorkspaceError) as ctx_tamper:
            rw.inspect_workspace(self.config, "rws-ro-1")
        self.assertEqual(ctx_tamper.exception.code, "READONLY_INPUT_TAMPERED")

    def test_concurrent_register_exec_deliver_and_archive_races(self) -> None:
        # 1. Concurrent register of same workspace_id -> exactly 1 succeeds, rest get WORKSPACE_ALREADY_EXISTS.
        def try_reg(_i: int) -> str:
            try:
                rw.register_workspace(
                    config=self.config,
                    workspace_id="rws-race-reg",
                    drive_grant_prefix="gdrive:research-out",
                    drive_folder_id="folder_id_valid_001",
                )
                return "OK"
            except rw.WorkspaceError as exc:
                return exc.code

        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(try_reg, range(6)))
        self.assertEqual(outcomes.count("OK"), 1, outcomes)
        self.assertEqual(outcomes.count("WORKSPACE_ALREADY_EXISTS"), 5, outcomes)

        # 2. Live bwrap exec holds active_execution -> concurrent exec/deliver/archive/recover MUST refuse!
        work_dir = Path(rw.inspect_workspace(self.config, "rws-race-reg")["workspace"]["work_dir"])
        (work_dir / "out.txt").write_text("clean result\n", encoding="utf-8")

        exec_results: list[tuple[int, dict[str, object]]] = []
        exec_errors: list[str] = []

        def run_slow_exec() -> None:
            try:
                res = rw.execute_in_workspace(
                    self.config,
                    "rws-race-reg",
                    ["/bin/sh", "-c", "sleep 0.8 && echo ok > /work/research/ran.txt"],
                    session_id="s-race-1",
                    run_id="r-race-1",
                )
                exec_results.append(res)
            except rw.WorkspaceError as exc:
                exec_errors.append(exc.code)

        t = threading.Thread(target=run_slow_exec)
        t.start()
        # Wait until active_execution is recorded in manifest.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            cur = rw.inspect_workspace(self.config, "rws-race-reg")["workspace"]
            if cur.get("active_execution") is not None:
                break
            time.sleep(0.05)

        with self.assertRaises(rw.WorkspaceError) as ctx_busy_exec:
            rw.execute_in_workspace(
                self.config, "rws-race-reg", ["/bin/true"], session_id="s-race-2", run_id="r-race-2"
            )
        self.assertEqual(ctx_busy_exec.exception.code, "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED")

        with self.assertRaises(rw.WorkspaceError) as ctx_busy_dlv:
            rw.deliver_from_workspace(
                self.config, "rws-race-reg", source="out.txt", destination="gdrive:research-out/r1"
            )
        self.assertEqual(ctx_busy_dlv.exception.code, "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED")

        with self.assertRaises(rw.WorkspaceError) as ctx_busy_arc:
            rw.archive_workspace(self.config, "rws-race-reg")
        self.assertEqual(ctx_busy_arc.exception.code, "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED")

        # Live process recovery MUST be refused!
        with self.assertRaises(rw.WorkspaceError) as ctx_live_rec:
            rw.recover_workspace(self.config, "rws-race-reg")
        self.assertEqual(ctx_live_rec.exception.code, "RECOVERY_BLOCKED_LIVE_PROCESS")

        t.join(timeout=10.0)
        self.assertEqual(exec_errors, [])
        self.assertEqual(len(exec_results), 1)
        self.assertEqual(exec_results[0][0], 0)
        self.assertTrue((work_dir / "ran.txt").is_file())

        # 3. deliver vs exec/archive race while rclone copy is in flight.
        self.rclone.copy_started_event = threading.Event()
        self.rclone.copy_release_event = threading.Event()
        dlv_out: list[dict[str, object]] = []

        def run_deliver() -> None:
            dlv_out.append(
                rw.deliver_from_workspace(
                    self.config,
                    "rws-race-reg",
                    source="out.txt",
                    destination="gdrive:research-out/run1",
                )
            )

        dt = threading.Thread(target=run_deliver)
        dt.start()
        self.assertTrue(self.rclone.copy_started_event.wait(timeout=5.0))
        try:
            with self.assertRaises(rw.WorkspaceError) as ctx_exec_during_dlv:
                rw.execute_in_workspace(
                    self.config, "rws-race-reg", ["/bin/true"], session_id="s-3", run_id="r-3"
                )
            self.assertEqual(ctx_exec_during_dlv.exception.code, "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED")

            with self.assertRaises(rw.WorkspaceError) as ctx_arc_during_dlv:
                rw.archive_workspace(self.config, "rws-race-reg")
            self.assertEqual(ctx_arc_during_dlv.exception.code, "WORKSPACE_BUSY_OR_RECOVERY_REQUIRED")

            with self.assertRaises(rw.WorkspaceError) as ctx_rec_during_dlv:
                rw.recover_workspace(self.config, "rws-race-reg")
            self.assertEqual(ctx_rec_during_dlv.exception.code, "RECOVERY_BLOCKED_LIVE_PROCESS")
        finally:
            self.rclone.copy_release_event.set()
            dt.join(timeout=5.0)
            self.rclone.copy_started_event = None
            self.rclone.copy_release_event = None

        self.assertEqual(dlv_out[0]["state"], "DELIVERED")

    def test_crash_recovery_all_phases_and_pgid_cleanup(self) -> None:
        rw.register_workspace(
            config=self.config,
            workspace_id="rws-rec-1",
            drive_grant_prefix="gdrive:research-out",
        )
        # 1. Verify PGID cleanup kills background sleep spawned inside bwrap.
        rc, _summary = rw.execute_in_workspace(
            self.config,
            "rws-rec-1",
            ["/bin/sh", "-c", "sleep 60 & echo bg_spawned"],
            session_id="s-pgid",
            run_id="r-pgid",
        )
        self.assertEqual(rc, 0)

        # 2. Simulate dead-process crashes across ADMITTING (no request_id), RUNNING, and active_delivery.
        dead_proc = subprocess.Popen([sys.executable, "-c", "pass"])
        dead_ident = rw.process_identity_for_pid(dead_proc.pid) or {
            "pid": dead_proc.pid,
            "boot_id": rw.read_boot_id(),
            "start_ticks": 1,
        }
        dead_proc.wait()

        # Phase ADMITTING without request_id:
        record, key, mpath, _ap, _lp = rw.load_and_verify_workspace(self.config, "rws-rec-1")
        record["state"] = "ACTIVE"
        record["active_execution"] = {
            "phase": "ADMITTING",
            "request_id": None,
            "client_id": "agy",
            "session_id": "s-dead-admit",
            "run_id": "r-dead-admit",
            "started_at": "2026-11-27T00:00:00+00:00",
            "command": ["/bin/true"],
            "owner_process": dead_ident,
            "child_process": None,
            "pid": None,
        }
        rw._sign_and_write_manifest(mpath, record, key)
        rec1 = rw.recover_workspace(self.config, "rws-rec-1")
        self.assertTrue(rec1["recovered"])
        self.assertEqual(rec1["state"], "RETAINED")
        self.assertEqual(rec1["wc_recovery_decision"]["code"], "PRE_ADMIT_INTERRUPTED")

        # Interrupted active_delivery -> marked PARTIAL_INTERRUPTED, NEVER DELIVERED!
        record, key, mpath, _ap, _lp = rw.load_and_verify_workspace(self.config, "rws-rec-1")
        record["active_delivery"] = {
            "delivery_id": "dlv-crashed",
            "phase": "UPLOADING",
            "source": "out.txt",
            "destination": "gdrive:research-out/r1",
            "target_folder_id": "folder_id_valid_001",
            "dry_run": False,
            "started_at": "2026-11-27T00:00:00+00:00",
            "owner_process": dead_ident,
        }
        rw._sign_and_write_manifest(mpath, record, key)
        rec2 = rw.recover_workspace(self.config, "rws-rec-1")
        self.assertTrue(rec2["recovered"])
        self.assertTrue(rec2["recovered_delivery"])
        self.assertEqual(rec2["state"], "RETAINED")
        ins = rw.inspect_workspace(self.config, "rws-rec-1")["workspace"]
        self.assertEqual(ins["deliveries"][-1]["status"], "PARTIAL_INTERRUPTED")
        self.assertNotEqual(ins["state"], "DELIVERED")

        # 3. Live SIGKILL recovery of real exec subprocess.
        script = (
            "import sys\n"
            f"sys.path.insert(0, {str(SRC)!r})\n"
            "from pathlib import Path\n"
            "from agent_toolchain import research_workspace as rw\n"
            f"cfg = rw.StorageConfig(state_root=Path({str(self.state_root)!r}), "
            f"data_root=Path({str(self.data_root)!r}), "
            "wc_runner=lambda args, allow_error: (0, {'decision': {'code': 'ADMITTED', 'request_ids': ['req-sigkill']}}), "
            "skip_governed_wc_check_for_test=True)\n"
            "rw.execute_in_workspace(cfg, 'rws-rec-1', ['/bin/sh', '-c', 'sleep 30'], session_id='s-kill', run_id='r-kill')\n"
        )
        proc = subprocess.Popen([sys.executable, "-c", script])
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                ws_now = rw.inspect_workspace(self.config, "rws-rec-1")["workspace"]
                if (ws_now.get("active_execution") or {}).get("phase") == "RUNNING":
                    break
                time.sleep(0.05)
            # Register matching fake WC row so recover settles it cleanly.
            self.wc.rows["req-sigkill"] = {
                "request_id": "req-sigkill",
                "state": "ALLOCATED",
                "holder_sha256": "a" * 64,
            }
            proc.send_signal(signal.SIGKILL)
            proc.wait(timeout=5.0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)

        # Wait up to 2s for bwrap (--die-with-parent + PR_SET_PDEATHSIG) to finish exiting cleanly.
        child_ident = (
            rw.inspect_workspace(self.config, "rws-rec-1")["workspace"].get("active_execution") or {}
        ).get("child_process")
        reap_deadline = time.monotonic() + 2.0
        while time.monotonic() < reap_deadline and rw.is_process_identity_alive(child_ident):
            time.sleep(0.05)
        self.assertFalse(rw.is_process_identity_alive(child_ident))
        rec3 = rw.recover_workspace(self.config, "rws-rec-1")
        self.assertTrue(rec3["recovered"])
        self.assertEqual(rec3["state"], "RETAINED")

    def test_drive_delivery_folder_id_overwrite_dry_run_partial_and_verified(self) -> None:
        # Protected U3-2A folder ID hard-refused at registration.
        with self.assertRaises(rw.WorkspaceError) as ctx_prot:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-prot-1",
                drive_grant_prefix="gdrive:1s3iKqVxDbxsiXeGGqJ4r6pu8g6kV5T2G/sub",
            )
        self.assertEqual(ctx_prot.exception.code, "DRIVE_PROTECTED_TARGET_DENIED")

        # Explicit folder ID mismatch refused at registration.
        with self.assertRaises(rw.WorkspaceError) as ctx_fid:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-fid-bad",
                drive_grant_prefix="gdrive:research-out",
                drive_folder_id="wrong_folder_id",
            )
        self.assertEqual(ctx_fid.exception.code, "DRIVE_FOLDER_ID_MISMATCH")

        # Duplicate ancestor folder name fails closed with DRIVE_FOLDER_ID_AMBIGUOUS.
        with self.assertRaises(rw.WorkspaceError) as ctx_dup:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-dup-anc",
                drive_grant_prefix="gdrive:dup-parent/child",
            )
        self.assertEqual(ctx_dup.exception.code, "DRIVE_FOLDER_ID_AMBIGUOUS")

        # Subfolder beneath protected U3-2A ancestor folder ID fails closed with DRIVE_PROTECTED_TARGET_DENIED.
        with self.assertRaises(rw.WorkspaceError) as ctx_prot_anc:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-prot-anc",
                drive_grant_prefix="gdrive:legacy-u3/sub",
            )
        self.assertEqual(ctx_prot_anc.exception.code, "DRIVE_PROTECTED_TARGET_DENIED")

        # Multi-level unambiguous path resolves step-by-step via --drive-root-folder-id.
        reg_multi = rw.register_workspace(
            config=self.config,
            workspace_id="rws-multi-lvl",
            drive_grant_prefix="gdrive:team/u3-2a-r1",
            drive_folder_id="folder_id_valid_002",
        )
        self.assertEqual(
            reg_multi["workspace"]["grant"]["drive_delivery_grant"]["target_folder_id"],
            "folder_id_valid_002",
        )

        # Register cleanly with matched folder ID.
        reg = rw.register_workspace(
            config=self.config,
            workspace_id="rws-dlv-1",
            drive_grant_prefix="gdrive:research-out",
            drive_folder_id="folder_id_valid_001",
        )
        work_dir = Path(reg["workspace"]["work_dir"])
        out_dir = work_dir / "outputs"
        out_dir.mkdir()
        (out_dir / "summary.md").write_text("# Report\n", encoding="utf-8")
        (out_dir / "data.csv").write_text("a,b\n1,2\n", encoding="utf-8")

        # 1. dry-run NEVER transitions state to DELIVERED!
        dry = rw.deliver_from_workspace(
            self.config,
            "rws-dlv-1",
            source="outputs",
            destination="gdrive:research-out/run-1",
            dry_run=True,
        )
        self.assertEqual(dry["receipt"]["status"], "DRY_RUN")
        self.assertEqual(dry["state"], "REGISTERED")
        self.assertIn("--drive-root-folder-id", self.rclone.copy_calls[-1])
        self.assertIn("--ignore-existing", self.rclone.copy_calls[-1])
        self.assertIn("--copy-links=false", self.rclone.copy_calls[-1])

        # 2. Folder ID swapped remotely before deliver -> DRIVE_FOLDER_ID_MISMATCH!
        self.rclone.set_root_folder_id("research-out", "swapped_attacker_folder")
        with self.assertRaises(rw.WorkspaceError) as ctx_swap:
            rw.deliver_from_workspace(
                self.config,
                "rws-dlv-1",
                source="outputs",
                destination="gdrive:research-out/run-1",
            )
        self.assertEqual(ctx_swap.exception.code, "DRIVE_FOLDER_ID_MISMATCH")
        self.rclone.set_root_folder_id("research-out", "folder_id_valid_001")

        # 3. Remote file already exists -> HARD REFUSE DRIVE_OVERWRITE_REFUSED before rclone copy!
        self.rclone.remote_files[("folder_id_valid_001", "run-existing")] = {
            "summary.md": {"Size": 10, "md5": "a" * 32, "ID": "existing-1"}
        }
        calls_before = len(self.rclone.copy_calls)
        with self.assertRaises(rw.WorkspaceError) as ctx_ow:
            rw.deliver_from_workspace(
                self.config,
                "rws-dlv-1",
                source="outputs",
                destination="gdrive:research-out/run-existing",
            )
        self.assertEqual(ctx_ow.exception.code, "DRIVE_OVERWRITE_REFUSED")
        self.assertEqual(len(self.rclone.copy_calls), calls_before)

        # 4. Partial upload / MD5 mismatch -> PARTIAL_FAILED receipt, state NOT DELIVERED!
        self.rclone.corrupt_md5_for = {"data.csv"}
        with self.assertRaises(rw.WorkspaceError) as ctx_md5:
            rw.deliver_from_workspace(
                self.config,
                "rws-dlv-1",
                source="outputs",
                destination="gdrive:research-out/run-corrupt",
            )
        self.assertEqual(ctx_md5.exception.code, "DRIVE_DELIVERY_VERIFICATION_FAILED")
        ins_partial = rw.inspect_workspace(self.config, "rws-dlv-1")["workspace"]
        self.assertNotEqual(ins_partial["state"], "DELIVERED")
        self.assertEqual(ins_partial["deliveries"][-1]["status"], "PARTIAL_FAILED")
        self.assertEqual(len(ins_partial["deliveries"][-1]["verified_files"]), 1)
        self.assertEqual(len(ins_partial["deliveries"][-1]["unverified_files"]), 1)
        self.rclone.corrupt_md5_for = set()

        # 5. Clean real upload -> 100% Size + MD5 readback verified -> DELIVERED!
        ok = rw.deliver_from_workspace(
            self.config,
            "rws-dlv-1",
            source="outputs",
            destination="gdrive:research-out/run-clean",
        )
        self.assertEqual(ok["state"], "DELIVERED")
        self.assertEqual(ok["receipt"]["status"], "VERIFIED_DELIVERED")
        self.assertEqual(len(ok["receipt"]["verified_files"]), 2)
        self.assertEqual(ok["receipt"]["unverified_files"], [])

        # 6. Archive freezes workspace terminally (second archive MUST refuse & never overwrite manifest!).
        arc = rw.archive_workspace(self.config, "rws-dlv-1")
        self.assertEqual(arc["state"], "ARCHIVED")
        first_archive_manifest = arc["archive_manifest"]
        with self.assertRaises(rw.WorkspaceError) as ctx_arc2:
            rw.archive_workspace(self.config, "rws-dlv-1")
        self.assertEqual(ctx_arc2.exception.code, "WORKSPACE_ARCHIVED")
        self.assertEqual(
            rw.inspect_workspace(self.config, "rws-dlv-1")["workspace"]["archive_manifest"],
            first_archive_manifest,
        )
        with self.assertRaises(rw.WorkspaceError) as ctx_arc:
            rw.deliver_from_workspace(
                self.config, "rws-dlv-1", source="outputs", destination="gdrive:research-out/run-2"
            )
        self.assertEqual(ctx_arc.exception.code, "WORKSPACE_ARCHIVED")

    def test_register_refuses_symlink_ancestors_and_work_dir_collision(self) -> None:
        real_parent = self.root / "real-parent"
        real_parent.mkdir()
        sym_parent = self.root / "sym-parent"
        sym_parent.symlink_to(real_parent)
        with self.assertRaises(rw.WorkspaceError) as ctx_anc:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-sym-anc",
                workspace_root=str(sym_parent / "nested-ws"),
            )
        self.assertEqual(ctx_anc.exception.code, "INVALID_WORKSPACE_ROOT")

        shared_root = self.root / "shared-ws-root"
        rw.register_workspace(
            config=self.config,
            workspace_id="rws-owner-1",
            workspace_root=str(shared_root),
        )
        with self.assertRaises(rw.WorkspaceError) as ctx_col:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-owner-2",
                workspace_root=str(shared_root),
            )
        self.assertEqual(ctx_col.exception.code, "WORKSPACE_PATH_COLLISION")

        with self.assertRaises(rw.WorkspaceError) as ctx_nest:
            rw.register_workspace(
                config=self.config,
                workspace_id="rws-owner-nested",
                workspace_root=str(shared_root / "work" / "child"),
            )
        self.assertEqual(ctx_nest.exception.code, "WORKSPACE_PATH_COLLISION")

    def test_bwrap_fail_closed_and_qoder_cn_hard_refusal(self) -> None:
        # qoder-cn strictly forbidden.
        with self.assertRaises(rw.WorkspaceError) as ctx_qcn:
            rw.register_workspace(config=self.config, workspace_id="rws-qcn", client_id="qoder-cn")
        self.assertEqual(ctx_qcn.exception.code, "CLIENT_FORBIDDEN")

        # Missing bwrap fails closed with SANDBOX_UNAVAILABLE.
        bad_cfg_missing = rw.StorageConfig(
            state_root=self.state_root,
            data_root=self.data_root,
            bwrap_bin=self.root / "no-such-bwrap",
            wc_runner=self.wc,
            skip_governed_wc_check_for_test=True,
        )
        rw.register_workspace(config=bad_cfg_missing, workspace_id="rws-nobwrap")
        with self.assertRaises(rw.WorkspaceError) as ctx_miss:
            rw.execute_in_workspace(
                bad_cfg_missing, "rws-nobwrap", ["/bin/true"], session_id="s1", run_id="r1"
            )
        self.assertEqual(ctx_miss.exception.code, "SANDBOX_UNAVAILABLE")

        # Symlink bwrap fails closed.
        sym_bwrap = self.root / "sym-bwrap"
        sym_bwrap.symlink_to("/usr/bin/bwrap")
        bad_cfg_sym = rw.StorageConfig(
            state_root=self.state_root,
            data_root=self.data_root,
            bwrap_bin=sym_bwrap,
            wc_runner=self.wc,
            skip_governed_wc_check_for_test=True,
        )
        with self.assertRaises(rw.WorkspaceError) as ctx_sym:
            rw.verify_bwrap(bad_cfg_sym)
        self.assertEqual(ctx_sym.exception.code, "SANDBOX_UNAVAILABLE")

        # Non-root bwrap copy fails closed in formal mode (allow_nonroot_bwrap_for_test=False).
        nonroot_bwrap = self.root / "nonroot-bwrap"
        shutil.copy2("/usr/bin/bwrap", nonroot_bwrap)
        os.chmod(nonroot_bwrap, 0o755)
        bad_cfg_nonroot = rw.StorageConfig(
            state_root=self.state_root,
            data_root=self.data_root,
            bwrap_bin=nonroot_bwrap,
            wc_runner=self.wc,
            skip_governed_wc_check_for_test=True,
        )
        with self.assertRaises(rw.WorkspaceError) as ctx_nr:
            rw.verify_bwrap(bad_cfg_nonroot)
        self.assertEqual(ctx_nr.exception.code, "SANDBOX_UNAVAILABLE")

    def test_live_bwrap_sandbox_isolation_readonly_erofs_and_runtime_client(self) -> None:
        ro_file = self.root / "ref_data.txt"
        ro_file.write_text("immutable-ref\n", encoding="utf-8")
        reg = rw.register_workspace(
            config=self.config,
            workspace_id="rws-sandbox-iso",
            readonly_files=[f"ref={ro_file}"],
        )
        work_dir = Path(reg["workspace"]["work_dir"])
        probe_script = (
            "import errno, json, os, pathlib, socket\n"
            "import research_egress_client\n"
            "res = {}\n"
            "res['ro_text'] = pathlib.Path('/work/readonly/ref').read_text(encoding='utf-8')\n"
            "try:\n"
            "    pathlib.Path('/work/readonly/pwn.txt').write_text('x', encoding='utf-8')\n"
            "    res['ro_write_errno'] = 0\n"
            "except OSError as e:\n"
            "    res['ro_write_errno'] = e.errno\n"
            f"res['state_visible'] = os.path.exists({str(self.state_root)!r})\n"
            "res['ssh_visible'] = os.path.exists(os.path.expanduser('~/.ssh'))\n"
            "res['client_exported'] = hasattr(research_egress_client, 'fetch_bytes') and hasattr(research_egress_client, 'download_file')\n"
            "try:\n"
            "    socket.create_connection(('127.0.0.1', 22), timeout=0.5)\n"
            "    res['net_blocked'] = False\n"
            "except OSError:\n"
            "    res['net_blocked'] = True\n"
            "pathlib.Path('/work/research/probe.json').write_text(json.dumps(res), encoding='utf-8')\n"
        )
        rc, _payload = rw.execute_in_workspace(
            self.config,
            "rws-sandbox-iso",
            ["/usr/bin/python3", "-c", probe_script],
            session_id="s-iso",
            run_id="r-iso",
        )
        self.assertEqual(rc, 0)
        obs = json.loads((work_dir / "probe.json").read_text(encoding="utf-8"))
        self.assertEqual(obs["ro_text"], "immutable-ref\n")
        self.assertEqual(obs["ro_write_errno"], 30)  # EROFS
        self.assertFalse(obs["state_visible"])
        self.assertFalse(obs["ssh_visible"])
        self.assertTrue(obs["client_exported"])
        self.assertTrue(obs["net_blocked"])


if __name__ == "__main__":
    unittest.main()
