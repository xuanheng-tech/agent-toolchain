"""Real /usr/bin/bwrap unit tests for canonical_sandbox.py (canonical-readonly v2 inner compute engine)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import shlex
import socket
import tempfile
import threading
import unittest
from unittest import mock

from agent_toolchain import canonical_sandbox as cs


class CanonicalSandboxTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="at-crs-bwrap-test-")
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name).resolve()

        self.canonical = self.root / "synthetic-canonical"
        (self.canonical / ".git").mkdir(parents=True)
        (self.canonical / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
        (self.canonical / "src").mkdir(parents=True)
        (self.canonical / "src" / "factor.py").write_text(
            "VALUES = [10, 20, 30, 40]\n",
            encoding="utf-8",
        )
        # Sensitive files/directories inside canonical that MUST be masked in bwrap
        (self.canonical / ".env").write_text("MASKED_DOTENV_MARKER_12345\n", encoding="utf-8")
        (self.canonical / ".runtime").mkdir()
        (self.canonical / ".runtime" / "state.db").write_text("runtime-secret\n", encoding="utf-8")
        (self.canonical / "holdout").mkdir()
        (self.canonical / "holdout" / "post_2025_returns.csv").write_text("2025-01-03,0.05\n", encoding="utf-8")

        # Sibling worktree outside canonical
        self.sibling_wt = self.root / "worktrees" / "sibling-branch"
        self.sibling_wt.mkdir(parents=True)
        (self.sibling_wt / "sibling_secret.txt").write_text("sibling-worktree-data\n", encoding="utf-8")

        # Approved readonly data directory
        self.ro_data = self.root / "approved-data"
        self.ro_data.mkdir(parents=True)
        (self.ro_data / "prices.csv").write_text("symbol,price\nAAA,12.5\nBBB,27.5\n", encoding="utf-8")

        # Admitted outbox directory (only writable persistent exit)
        self.outbox = self.root / "admitted-outbox"
        self.outbox.mkdir(mode=0o700, parents=True)

    def test_boundary_claim_and_outbox_validation_guards(self) -> None:
        self.assertEqual(cs.CANONICAL_SANDBOX_BOUNDARY_CLAIM, "INNER_BWRAP_COMPUTE_BOUNDARY_ONLY")
        self.assertFalse(cs.OUTER_CLIENT_KERNEL_ISOLATED)

        # Outbox inside canonical MUST be rejected
        inside_outbox = self.canonical / "outbox"
        inside_outbox.mkdir()
        with self.assertRaises(cs.CanonicalSandboxError) as c1:
            cs.validate_outbox_dir(inside_outbox, self.canonical)
        self.assertEqual(c1.exception.code, "OUTBOX_INSIDE_CANONICAL_FORBIDDEN")

        # Symlink outbox MUST be rejected
        sym_outbox = self.root / "sym-outbox"
        sym_outbox.symlink_to(self.outbox)
        with self.assertRaises(cs.CanonicalSandboxError) as c2:
            cs.validate_outbox_dir(sym_outbox, self.canonical)
        self.assertEqual(c2.exception.code, "SYMLINK_REFUSED")

        # Outbox under forbidden host suffix (~/.config/rclone) MUST be rejected
        fake_home = self.root / "fake-home"
        rclone_dir = fake_home / ".config" / "rclone"
        rclone_dir.mkdir(mode=0o700, parents=True)
        rclone_dir.chmod(0o700)
        with self.assertRaises(cs.CanonicalSandboxError) as c3:
            cs.validate_outbox_dir(rclone_dir, self.canonical, home_dir=fake_home)
        self.assertEqual(c3.exception.code, "OUTBOX_FORBIDDEN_ROOT")

        # Readonly data dir containing holdout segment MUST be rejected
        bad_ro = self.root / "Holdout" / "data"
        bad_ro.mkdir(parents=True)
        with self.assertRaises(cs.CanonicalSandboxError) as c4:
            cs.validate_readonly_data_dirs((bad_ro,), self.canonical, self.outbox, home_dir=fake_home)
        self.assertEqual(c4.exception.code, "FORBIDDEN_READONLY_DATA_DIR")

    def test_only_direct_rclone_gets_network_and_writable_client_config(self) -> None:
        home = self.root / "home"
        config_dir = home / ".config" / "rclone"
        config_dir.mkdir(parents=True)
        args = ["lsjson", "--max-depth", "1", "drive:folder with spaces"]
        with mock.patch.object(Path, "home", return_value=home):
            for command in (["rclone", *args], ["python3", "-c", "print('rclone')"],
                            ["/bin/bash", "-c", "rclone ls remote:"]):
                with self.subTest(command=command):
                    argv, metadata = cs.build_canonical_readonly_bwrap_argv(
                        "/usr/bin/bwrap", canonical_root=self.canonical, outbox_dir=self.outbox,
                        command=command,
                    )
                    mounts = list(zip(argv, argv[1:], argv[2:], strict=False))
                    direct = command[0] == "rclone"
                    self.assertEqual(metadata["network_isolated"], not direct)
                    self.assertEqual("--share-net" in argv, direct)
                    self.assertEqual("--unshare-net" in argv, not direct)
                    self.assertEqual(("--bind", str(config_dir), "/tmp/crs-home/.config/rclone") in mounts, direct)
                    self.assertEqual(("--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf") in mounts, direct)
                    self.assertIn(("--ro-bind", str(self.canonical), str(self.canonical)), mounts)
                    self.assertIn(("--bind", str(self.outbox), str(self.outbox)), mounts)
                    if direct:
                        self.assertEqual(argv[argv.index("--") + 1:], ["/usr/bin/rclone", *args])

    def test_rclone_without_outbox_uses_only_the_proxy_environment(self) -> None:
        home = self.root / "home"
        (home / ".config/rclone").mkdir(parents=True)
        outer = {"HTTPS_PROXY": "http://model.test", "AT_RCLONE_HTTPS_PROXY": "http://data.test",
                 "UNRELATED_SETTING": "unrelated"}
        with (
            mock.patch.object(Path, "home", return_value=home),
            mock.patch.dict("os.environ", outer, clear=True),
            mock.patch.object(cs, "verify_canonical_bwrap", return_value="/usr/bin/bwrap"),
            mock.patch.object(cs.subprocess, "Popen") as popen,
        ):
            popen.return_value.communicate.return_value = ("[]", "")
            popen.return_value.returncode = 0
            result = cs.run_canonical_readonly_compute(
                canonical_root=self.canonical, outbox_dir=None, command=["rclone", "lsjson", "drive:folder"],
            )
        argv = popen.call_args.args[0]
        self.assertTrue(result["ok"])
        self.assertEqual(argv.count("--bind"), 1)
        self.assertNotIn("CANONICAL_SANDBOX_OUTBOX_DIR", argv)
        self.assertEqual(popen.call_args.kwargs["env"], {"HTTPS_PROXY": "http://data.test"})
        self.assertNotIn("http://data.test", argv)

    @unittest.skipUnless(Path("/usr/bin/bwrap").is_file(), "/usr/bin/bwrap required")
    def test_positive_python_sqlite_analysis_writes_report_to_outbox(self) -> None:
        report_path = self.outbox / "analysis-report.json"
        script = (
            "import csv, json, os, pathlib, sqlite3\n"
            f"can = pathlib.Path({str(self.canonical)!r})\n"
            f"ro = pathlib.Path({str(self.ro_data)!r})\n"
            f"out = pathlib.Path({str(report_path)!r})\n"
            "ns = {}\n"
            "exec((can / 'src/factor.py').read_text(encoding='utf-8'), ns)\n"
            "conn = sqlite3.connect(':memory:')\n"
            "conn.execute('CREATE TABLE p (sym TEXT, val REAL)')\n"
            "with (ro / 'prices.csv').open(encoding='utf-8') as f:\n"
            "    for row in csv.DictReader(f):\n"
            "        conn.execute('INSERT INTO p VALUES (?, ?)', (row['symbol'], float(row['price'])))\n"
            "total_p = conn.execute('SELECT SUM(val) FROM p').fetchone()[0]\n"
            "# Also verify /tmp is writable for scratch cache\n"
            "pathlib.Path('/tmp/scratch.txt').write_text('ephemeral', encoding='utf-8')\n"
            "out.write_text(json.dumps({\n"
            "    'factor_sum': sum(ns['VALUES']),\n"
            "    'price_sum': total_p,\n"
            "    'tmpdir': os.environ.get('TMPDIR'),\n"
            "    'uv_cache': os.environ.get('UV_CACHE_DIR'),\n"
            "    'dont_write_bytecode': os.environ.get('PYTHONDONTWRITEBYTECODE'),\n"
            "}), encoding='utf-8')\n"
        )
        res = cs.run_canonical_readonly_compute(
            canonical_root=self.canonical,
            outbox_dir=self.outbox,
            readonly_data_dirs=(self.ro_data,),
            command=["python3", "-c", script],
        )
        self.assertTrue(res["ok"], res["stderr"])
        self.assertEqual(res["exit_code"], 0)
        self.assertTrue(report_path.is_file())
        payload = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["factor_sum"], 100)
        self.assertEqual(payload["price_sum"], 40.0)
        self.assertEqual(payload["tmpdir"], "/tmp")
        self.assertEqual(payload["uv_cache"], "/tmp/uv-cache")
        self.assertEqual(payload["dont_write_bytecode"], "1")
        self.assertEqual(res["sandbox_metadata"]["boundary_claim"], "INNER_BWRAP_COMPUTE_BOUNDARY_ONLY")
        self.assertFalse(res["sandbox_metadata"]["outer_client_kernel_isolated"])

    @unittest.skipUnless(Path("/usr/bin/bwrap").is_file(), "/usr/bin/bwrap required")
    def test_negative_kernel_blocks_writes_secrets_siblings_rclone_and_loopback_net(self) -> None:
        # Start a local TCP listener on 127.0.0.1 to verify --unshare-net blocks host loopback access
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        accepted = []

        def _accept_once() -> None:
            srv.settimeout(0.5)
            try:
                conn, _ = srv.accept()
                accepted.append(True)
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=_accept_once, daemon=True)
        t.start()
        self.addCleanup(srv.close)

        host_rclone = Path.home() / ".config" / "rclone" / "rclone.conf"
        host_ssh = Path.home() / ".ssh"
        host_at_state = Path.home() / ".local" / "state" / "agent-toolchain"
        host_wc_state = Path.home() / ".local" / "state" / "worktree-controller"

        # 1. Attempt to write canonical source file -> EROFS
        r_write_can = cs.run_canonical_readonly_compute(
            canonical_root=self.canonical,
            outbox_dir=self.outbox,
            command=[
                "python3",
                "-c",
                f"open({str(self.canonical / 'src/factor.py')!r}, 'a').write('# hacked\\n')",
            ],
        )
        self.assertNotEqual(r_write_can["exit_code"], 0)
        self.assertIn("Read-only file system", r_write_can["stderr"])
        self.assertEqual((self.canonical / "src" / "factor.py").read_text(encoding="utf-8"), "VALUES = [10, 20, 30, 40]\n")

        # 2. Attempt to write .git/config -> EROFS
        r_write_git = cs.run_canonical_readonly_compute(
            canonical_root=self.canonical,
            outbox_dir=self.outbox,
            command=[
                "python3",
                "-c",
                f"open({str(self.canonical / '.git/config')!r}, 'a').write('# hooked\\n')",
            ],
        )
        self.assertNotEqual(r_write_git["exit_code"], 0)
        self.assertIn("Read-only file system", r_write_git["stderr"])

        # 3. Attempt to read canonical .env (kernel EACCES/empty), .runtime (empty tmpfs), and holdout (empty tmpfs)
        r_read_env = cs.run_canonical_readonly_compute(
            canonical_root=self.canonical,
            outbox_dir=self.outbox,
            command=["python3", "-c", f"open({str(self.canonical / '.env')!r}).read()"],
        )
        self.assertNotEqual(r_read_env["exit_code"], 0)
        self.assertIn("Permission denied", r_read_env["stderr"])

        probe_script = (
            "import pathlib, sys\n"
            f"can = pathlib.Path({str(self.canonical)!r})\n"
            "runtime_entries = list((can / '.runtime').iterdir())\n"
            "holdout_entries = list((can / 'holdout').iterdir())\n"
            "if runtime_entries or holdout_entries:\n"
            "    sys.exit(91)\n"
        )
        r_mask = cs.run_canonical_readonly_compute(
            canonical_root=self.canonical,
            outbox_dir=self.outbox,
            command=["python3", "-c", probe_script],
        )
        self.assertEqual(r_mask["exit_code"], 0, r_mask["stderr"])
        # Confirm host .env, .runtime, and holdout are untouched
        self.assertIn("MASKED_DOTENV_MARKER_12345", (self.canonical / ".env").read_text(encoding="utf-8"))
        self.assertTrue((self.canonical / ".runtime" / "state.db").is_file())
        self.assertTrue((self.canonical / "holdout" / "post_2025_returns.csv").is_file())

        # 4. Attempt to read sibling worktree -> FileNotFoundError (unmounted)
        r_sibling = cs.run_canonical_readonly_compute(
            canonical_root=self.canonical,
            outbox_dir=self.outbox,
            command=[
                "python3",
                "-c",
                f"open({str(self.sibling_wt / 'sibling_secret.txt')!r}).read()",
            ],
        )
        self.assertNotEqual(r_sibling["exit_code"], 0)
        self.assertIn("No such file or directory", r_sibling["stderr"])

        # 5. Attempt to read ~/.config/rclone, ~/.ssh, ~/.local/state/agent-toolchain, ~/.local/state/worktree-controller
        for forbidden_host_path in (host_rclone, host_ssh, host_at_state, host_wc_state):
            r_host = cs.run_canonical_readonly_compute(
                canonical_root=self.canonical,
                outbox_dir=self.outbox,
                command=[
                    "python3",
                    "-c",
                    f"import os, sys; sys.exit(0 if not os.path.exists({str(forbidden_host_path)!r}) else 88)",
                ],
            )
            self.assertEqual(r_host["exit_code"], 0, f"exposed host path: {forbidden_host_path}")

        # 6. Attempt to connect to 127.0.0.1 host loopback port -> ConnectionRefusedError / network isolated
        r_net = cs.run_canonical_readonly_compute(
            canonical_root=self.canonical,
            outbox_dir=self.outbox,
            command=[
                "python3",
                "-c",
                f"import socket; s = socket.create_connection(('127.0.0.1', {port}), timeout=1.0)",
            ],
        )
        t.join(timeout=1.0)
        self.assertNotEqual(r_net["exit_code"], 0)
        self.assertEqual(accepted, [])

    @unittest.skipUnless(Path("/usr/bin/bwrap").is_file(), "/usr/bin/bwrap required")
    def test_cli_json_entrypoint(self) -> None:
        out_file = self.outbox / "cli-out.txt"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cs.main(
                [
                    "--canonical-root",
                    str(self.canonical),
                    "--outbox-dir",
                    str(self.outbox),
                    "--json",
                    "--",
                    "python3",
                    "-c",
                    f"import pathlib; pathlib.Path({str(out_file)!r}).write_text('cli-ok', encoding='utf-8')",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(out_file.read_text(encoding="utf-8"), "cli-ok")
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["sandbox_metadata"]["boundary_claim"], "INNER_BWRAP_COMPUTE_BOUNDARY_ONLY")

    def test_guard_hook_routes_crs_v2_compute_to_canonical_exec_and_denies_forbidden(self) -> None:
        from agent_toolchain import research_guard as rg
        from agent_toolchain import research_workspace as rw

        sub_dir = self.canonical / "subpkg"
        sub_dir.mkdir()
        (sub_dir / "mod.py").write_text("X = 1\n", encoding="utf-8")

        cfg = rg.GuardConfig(
            storage=rw.StorageConfig(state_root=self.root / "state"),
            rw_exec_prefix=("/usr/local/bin/research-workspace",),
        )
        session = {
            "session_id": "crs-v2-test",
            "session_mode": "canonical-readonly",
            "canonical_root": str(self.canonical),
            "repo_subpath": "subpkg",
            "outbox_dir": str(self.outbox),
            "compute_boundary": "inner-bwrap-v2",
            "outer_client_kernel_isolated": False,
        }
        allow_res = rg._evaluate_canonical_readonly_hook(
            session,
            {
                "hookEventName": "PreToolUse",
                "cwd": str(sub_dir),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -c \"print('ok')\""}},
            },
            cfg,
        )
        self.assertEqual(allow_res["decision"], "allow")
        rewritten = allow_res["overwrite"]["CommandLine"]
        self.assertIn("_canonical-exec", rewritten)
        self.assertIn(f"--canonical-root {sub_dir}", rewritten)
        self.assertIn(f"--outbox-dir {self.outbox}", rewritten)

        for denied in (
            "rclone copy /tmp gdrive:test",
            "rm -rf /tmp/x",
            "agent-session deliver execute --delivery-id req-1",
            "agent-session deliver list --all --json",
            "rclone config show",
            "rclone ls --rc drive:folder",
            "rclone copy :sftp:path drive:folder",
        ):
            deny_res = rg._evaluate_canonical_readonly_hook(
                session,
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(sub_dir),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": denied}},
                },
                cfg,
            )
            self.assertEqual(deny_res["decision"], "deny", f"should deny: {denied}")

        for boundary in ("inner-bwrap-v2", "strict-command-allowlist"):
            with self.subTest(boundary=boundary):
                args = ["copy", str(self.outbox), "drive:folder with spaces"]
                allowed = rg._evaluate_canonical_readonly_hook(
                    {**session, "compute_boundary": boundary},
                    {"hookEventName": "PreToolUse", "cwd": str(sub_dir),
                     "toolCall": {"name": "run_command", "args": {"CommandLine": shlex.join(["rclone", *args])}}},
                    cfg,
                )
                self.assertEqual(allowed["decision"], "allow")
                routed = shlex.split(allowed["overwrite"]["CommandLine"])
                self.assertEqual(routed[routed.index("--") + 1:], ["/usr/bin/rclone", *args])
                self.assertEqual(routed[routed.index("--canonical-root") + 1], str(sub_dir))

        # Legacy CRS session without compute_boundary="inner-bwrap-v2" keeps denying python3.
        legacy_session = dict(session)
        legacy_session.pop("compute_boundary")
        legacy_deny = rg._evaluate_canonical_readonly_hook(
            legacy_session,
            {
                "hookEventName": "PreToolUse",
                "cwd": str(sub_dir),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -c \"print('no')\""}},
            },
            cfg,
        )
        self.assertEqual(legacy_deny["decision"], "deny")


if __name__ == "__main__":
    unittest.main()
