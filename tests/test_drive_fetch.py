from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest import mock

from agent_toolchain import agent_session as cli
from agent_toolchain import artifact_delivery as ad
from agent_toolchain import drive_fetch
from agent_toolchain import research_guard as guard
from agent_toolchain import research_jobs as jobs
from agent_toolchain import research_workspace as rw
from tests.test_research_jobs import FakeRcloneDrive


class FetchDrive(FakeRcloneDrive):
    def __init__(self):
        super().__init__(
            parent_prefix="Org/Track",
            drive_files={
                "report_file": b"alpha",
                "native_file": b"test export",
                "shared_file": b"shared",
            },
        )
        self.calls = []
        self.children = {
            self.parent_folder_id: [{"ID": "nested_folder", "IsDir": True}],
            "nested_folder": [self.file("report_file"), self.file("native_file", native=True)],
            "outside_folder": [self.file("shared_file")],
        }

    def file(self, fid, *, native=False):
        raw = self.drive_files[fid]
        return {
            "ID": fid,
            "Name": "draft.docx" if native else "report.txt",
            "IsDir": False,
            "ModTime": "2026-12-01T02:03:04Z",
            "MimeType": drive_fetch._DOCX if native else "text/plain",
            "Size": -1 if native else len(raw),
            "Hashes": {} if native else {"MD5": hashlib.md5(raw).hexdigest()},
        }

    def __call__(self, argv):
        self.calls.append(argv)
        if argv[0] == "lsjson" and "--dirs-only" not in argv:
            assert "--drive-skip-shortcuts" in argv
            parent = argv[argv.index("--drive-root-folder-id") + 1]
            return 0, json.dumps(self.children[parent]), ""
        return super().__call__(argv)

    def copies(self):
        return [a for a in self.calls if a[:2] == ["backend", "copyid"]]


class DriveFetchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.enterContext(mock.patch.object(Path, "home", return_value=self.home))
        # Model the service's host namespace. Signed /proc session matching still runs for all CLI calls.
        self.enterContext(mock.patch.object(ad, "host_terminal_violation", return_value=None))
        self.drive = FetchDrive()
        self.storage = rw.StorageConfig(
            state_root=self.home / "sessions",
            rclone_runner=self.drive,
            skip_governed_wc_check_for_test=True,
        )
        self.cfg = ad.GovernanceConfig(
            governance_root=self.home / "governance",
            storage=self.storage,
            wc_describe_runner=lambda _: {"code": "OUTSIDE_CONTROLLER_GOVERNANCE"},
        )
        self.repo = self.home / "checkout"
        self.repo.mkdir()
        exe = self.home / "bin" / "agent-session"
        exe.parent.mkdir()
        exe.touch(mode=0o700)
        self.sid = "session-inbound-test"

    def call(self, *args, error=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(list(args), _gov_config=self.cfg)
        if error:
            self.assertNotEqual(rc, 0)
            self.assertEqual(json.loads(err.getvalue())["code"], error)
            return
        self.assertEqual(rc, 0, err.getvalue())
        return json.loads(out.getvalue())

    def grant(self, *args, access="read"):
        return self.call(
            "grant",
            "register",
            "--grant-id",
            "grant-test",
            "--access",
            access,
            "--prefix",
            "gdrive:Org/Track",
            "--folder-id",
            self.drive.parent_folder_id,
            *args,
        )

    def bind(self):
        rw.write_session_record(
            self.storage,
            {
                **rw.current_process_identity(),
                "exe_realpath": os.path.realpath("/proc/self/exe"),
                "session_id": self.sid,
                "session_mode": "canonical-readonly",
                "canonical_root": str(self.repo),
                "task_id": "task-one",
                "client_id": "agy",
            },
        )

    def unbind(self):
        rw.remove_session_record(self.storage, self.sid)

    def request(self, fid="report_file", *args, error=None):
        return self.call(
            "fetch", "request", "--grant-id", "grant-test", "--file-id", fid, *args, error=error
        )

    def worker(self):
        self.unbind()
        result = self.call("fetch", "dispatch-pending")
        self.bind()
        return result["fetches"]

    def hook(self, tool, args):
        return guard.evaluate_pretool_hook(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.repo),
                "toolCall": {"name": tool, "args": args},
            },
            config=guard.GuardConfig(storage=self.storage),
        )

    def test_guarded_request_host_dispatch_and_read(self):
        self.grant("--allowed-client", "agy", "--allowed-task-pattern", "^task-one$")
        self.bind()
        self.drive.calls.clear()
        command = "agent-session fetch request --grant-id grant-test --file-id report_file"
        allowed = self.hook("run_command", {"CommandLine": command})
        self.assertEqual(allowed["decision"], "allow", allowed)
        queued = self.call(*shlex.split(allowed["overwrite"]["CommandLine"])[1:])
        fid = queued["fetch_id"]
        self.assertEqual(queued["status"], "PENDING")
        self.assertEqual(
            self.call("fetch", "list")["fetches"], [{k: v for k, v in queued.items() if k != "ok"}]
        )
        self.assertEqual(self.drive.calls, [])
        self.call("fetch", "dispatch-pending", error="UNTRUSTED_CALLER_CONTEXT")
        self.assertEqual(
            self.hook("run_command", {"CommandLine": "agent-session fetch dispatch-pending"})[
                "decision"
            ],
            "deny",
        )
        self.worker()
        ready = self.call("fetch", "status", "--fetch-id", fid)
        self.assertEqual(ready["status"], "READY")
        r = ready["receipt"]
        self.assertEqual((r["file_id"], r["size"], r["mimeType"]), ("report_file", 5, "text/plain"))
        self.assertEqual(r["md5"], hashlib.md5(b"alpha").hexdigest())
        self.assertEqual(r["sha256"], hashlib.sha256(b"alpha").hexdigest())
        self.assertEqual(r["parent_ids"], [self.drive.parent_folder_id, "nested_folder"])
        self.assertEqual(r["modifiedTime"], "2026-12-01T02:03:04Z")
        file = Path(r["inbox_path"])
        self.assertEqual(file.read_bytes(), b"alpha")
        self.assertEqual(self.hook("view_file", {"AbsolutePath": str(file)})["decision"], "allow")
        self.assertEqual(self.hook("write_to_file", {"TargetFile": str(file)})["decision"], "deny")
        self.unbind()
        self.sid = "other-session"
        self.bind()
        self.assertEqual(self.call("fetch", "list")["fetches"], [])
        self.call("fetch", "status", "--fetch-id", fid, error="CALLER_TASK_SCOPE_DENIED")
        self.assertEqual(self.hook("view_file", {"AbsolutePath": str(file)})["decision"], "deny")
        self.assertEqual(self.worker(), [])
        self.assertEqual(len(self.drive.copies()), 1)

    def test_explicit_file_and_single_use(self):
        self.grant("--read-file", "outside_folder/shared_file", "--single-use")
        self.bind()
        self.request("shared_file")
        self.request("shared_file")
        results = self.worker()
        self.assertCountEqual([r["status"] for r in results], ["READY", "FAILED"])
        success = next(r for r in results if r["status"] == "READY")
        self.assertEqual(success["receipt"]["parent_ids"], ["outside_folder"])
        self.assertEqual(Path(success["receipt"]["inbox_path"]).read_bytes(), b"shared")
        self.request(error="SINGLE_USE_GRANT_EXHAUSTED")
        self.assertEqual(len(self.drive.copies()), 1)

    def test_scope_and_access_direction(self):
        self.grant()
        with self.assertRaises(ad.GovernanceError) as cm:
            ad._resolve_drive_authorization(
                self.cfg, mode="canonical-readonly", drive_grant_id="grant-test"
            )
        self.assertEqual(cm.exception.code, "DRIVE_GRANT_ACCESS_DENIED")
        self.bind()
        self.request("shared_file")
        self.assertEqual(self.worker()[0]["error"]["code"], "DRIVE_FILE_OUT_OF_SCOPE")
        self.assertFalse(self.drive.copies())

    def test_legacy_write_grant_cannot_read(self):
        auth = self.grant(access="write")
        self.assertNotIn("access", auth["grant"]["grant"])
        self.bind()
        self.request(error="DRIVE_GRANT_ACCESS_DENIED")

    def test_revocation_while_queued(self):
        self.grant()
        self.bind()
        self.request()
        self.unbind()
        self.call("grant", "revoke", "--grant-id", "grant-test")
        self.bind()
        self.request(error="DRIVE_GRANT_REVOKED")
        self.assertEqual(self.worker()[0]["error"]["code"], "DRIVE_GRANT_REVOKED")
        self.assertFalse(self.drive.copies())

    def test_size_limit_including_unknown_export_size(self):
        self.grant("--max-file-bytes", "4")
        self.bind()
        self.request()
        self.request("native_file")
        for record in self.worker():
            self.assertEqual(record["error"]["code"], "READONLY_INPUT_TOO_LARGE")
            self.assertNotIn("receipt", record)
        (argv,) = self.drive.copies()
        self.assertEqual(argv[argv.index("--max-transfer") + 1], "5B")
        self.assertEqual(argv[-2], "native_file")

    def test_native_doc_export(self):
        self.grant()
        self.bind()
        self.request("native_file", "--name", "decision")
        receipt = self.worker()[0]["receipt"]
        self.assertEqual(receipt["export_format"], "docx")
        self.assertEqual(receipt["mimeType"], "application/vnd.google-apps.document")
        self.assertEqual(Path(receipt["inbox_path"]).name, "decision.docx")
        self.assertEqual(
            Path(receipt["inbox_path"]).read_bytes(), self.drive.drive_files["native_file"]
        )
        (argv,) = self.drive.copies()
        self.assertEqual(argv[argv.index("--drive-export-formats") + 1], "docx")

    def test_move_during_download_never_publishes(self):
        self.grant()
        self.bind()
        self.request()

        def move_after_copy(*args, **kwargs):
            result = original(*args, **kwargs)
            self.drive.children[self.drive.parent_folder_id].clear()
            return result

        original = jobs._fetch_drive_input_file
        with mock.patch.object(jobs, "_fetch_drive_input_file", side_effect=move_after_copy):
            (failed,) = self.worker()
        self.assertEqual(failed["error"]["code"], "DRIVE_SOURCE_CHANGED")
        self.assertFalse(
            drive_fetch.guarded_inbox(rw.find_matching_ancestor_session(self.storage)).exists()
        )

    def test_restart_finishes_committed_download_once(self):
        self.grant("--single-use")
        self.bind()
        request = self.request()
        self.unbind()
        with (
            mock.patch.object(drive_fetch, "_publish", side_effect=InterruptedError),
            self.assertRaises(InterruptedError),
        ):
            drive_fetch.dispatch(self.cfg)
        self.bind()
        self.assertEqual(
            self.call("fetch", "status", "--fetch-id", request["fetch_id"])["status"], "PENDING"
        )
        self.unbind()
        with ThreadPoolExecutor(max_workers=2) as pool:
            counts = [
                len(result["fetches"])
                for result in pool.map(drive_fetch.dispatch, [self.cfg, self.cfg])
            ]
        self.assertCountEqual(counts, [1, 0])
        self.assertEqual(len(self.drive.copies()), 1)
        self.bind()
        receipt = self.call("fetch", "status", "--fetch-id", request["fetch_id"])["receipt"]
        self.assertEqual(Path(receipt["inbox_path"]).read_bytes(), b"alpha")
        self.request(error="SINGLE_USE_GRANT_EXHAUSTED")

    def test_signed_research_session_uses_same_queue(self):
        self.grant("--allow-mode", "research-workspace")
        w = rw.register_workspace(config=self.storage, workspace_id="fetch-workspace")["workspace"]
        session = {
            **rw.current_process_identity(),
            "session_id": self.sid,
            "workspace_id": w["workspace_id"],
            "client_id": "agy",
            "exe_realpath": os.path.realpath("/proc/self/exe"),
            "grant_sha256": w["grant_sha256"],
            "work_dir": w["work_dir"],
            "readonly_dir": w["readonly_dir"],
        }
        rw.write_session_record(self.storage, session)

        def research_hook(tool, args):
            return guard.evaluate_pretool_hook(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": w["work_dir"],
                    "toolCall": {"name": tool, "args": args},
                },
                config=guard.GuardConfig(storage=self.storage),
            )

        allowed = research_hook(
            "run_command",
            {
                "CommandLine": "agent-session fetch request --grant-id grant-test --file-id report_file"
            },
        )
        self.assertEqual(allowed["decision"], "allow", allowed)
        fid = self.call(*shlex.split(allowed["overwrite"]["CommandLine"])[1:])["fetch_id"]
        self.unbind()
        self.call("fetch", "dispatch-pending")
        rw.write_session_record(self.storage, session)
        path = self.call("fetch", "status", "--fetch-id", fid)["receipt"]["inbox_path"]
        self.assertEqual(research_hook("view_file", {"AbsolutePath": path})["decision"], "allow")
        self.assertEqual(research_hook("write_to_file", {"TargetFile": path})["decision"], "deny")

    def test_installer_watches_pending_records(self):
        bin_dir = self.home / "bin"
        config = jobs.JobStorageConfig(
            state_root=self.home / "jobs",
            ws_config=self.storage,
            governance_root=self.cfg.governance_root,
            skip_caller_boundary_check_for_test=True,
        )
        rw_bin = bin_dir / "research-workspace"
        rw_bin.touch(mode=0o700)
        units = self.home / "units"
        proxy = {"HTTPS_PROXY": "http://127.0.0.1:7894", "NO_PROXY": "localhost"}
        with mock.patch.dict(os.environ, proxy, clear=False):
            for name in ("HTTP_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
                os.environ.pop(name, None)
            jobs.install_job_dispatcher(config, unit_dir=units, rw_bin=rw_bin, enable=False)
        for unit in ("agent-toolchain-drive-fetch.service", "agent-toolchain-research-jobs.service"):
            body = (units / unit).read_text()
            self.assertIn('Environment="HTTPS_PROXY=http://127.0.0.1:7894"', body)
            self.assertIn('Environment="NO_PROXY=localhost"', body)
            self.assertNotIn("HTTP_PROXY=", body.replace("HTTPS_PROXY=", ""))
        path = (units / "agent-toolchain-drive-fetch.path").read_text()
        service = (units / "agent-toolchain-drive-fetch.service").read_text()
        self.assertIn(
            f"PathExistsGlob={self.cfg.governance_root}/fetches/pending/fetch-*.json", path
        )
        self.assertIn("Unit=agent-toolchain-drive-fetch.service", path)
        self.assertIn("Type=oneshot", service)
        self.assertIn(
            f'ExecStart="{bin_dir}/agent-session" "fetch" "dispatch-pending" "--json"', service
        )

    def test_bare_provider_session_scope(self):
        self.grant("--allowed-client", "agy")
        provider = {
            "provider": "agy",
            "pid": 1234,
            "start_ticks": 91,
            "boot_id": "boot",
            "exe_realpath": "/test/agy",
        }
        with mock.patch.object(ad, "_detect_provider_ancestor_from_lineage", return_value=provider):
            self.request()
            self.assertEqual(len(self.call("fetch", "list")["fetches"]), 1)
            provider["start_ticks"] += 1
            self.assertEqual(self.call("fetch", "list")["fetches"], [])
            provider["provider"] = "claude"
            self.request(error="CLIENT_NOT_ALLOWED_BY_GRANT")

    def test_bare_provider_scope_survives_binary_replacement(self):
        self.enterContext(mock.patch.object(ad.pwd, "getpwuid", return_value=mock.Mock(pw_dir=str(self.home))))
        executable = self.home / ".local/bin/agy"
        executable.parent.mkdir(parents=True)
        executable.touch()
        entry = {
            "pid": 1234,
            "start_ticks": 91,
            "boot_id": "boot-test",
            "state": "S",
            "exe_realpath": str(executable),
        }
        original = ad._detect_provider_ancestor_from_lineage([entry])
        self.assertEqual(original["provider"], "agy")
        with executable.open("rb") as running:
            executable.unlink()
            executable.touch()
            entry["exe_realpath"] += " (deleted)"
            with mock.patch.object(os, "open", side_effect=lambda *_: os.dup(running.fileno())):
                updated = ad._detect_provider_ancestor_from_lineage([entry])
                self.assertEqual(updated, original)
                entry["state"] = "Z"
                self.assertIsNone(ad._detect_provider_ancestor_from_lineage([entry]))
        entry["state"] = "S"
        literal_name = Path(entry["exe_realpath"])
        literal_name.touch()
        with literal_name.open("rb") as literal, mock.patch.object(
            os, "open", side_effect=lambda *_: os.dup(literal.fileno())
        ):
            with self.assertRaises(ad.GovernanceError) as caught:
                ad._detect_provider_ancestor_from_lineage([entry])
            self.assertEqual(caught.exception.code, "UNTRUSTED_CALLER_CONTEXT")
        entry["exe_realpath"] = "/tmp/evil (deleted)"
        self.assertIsNone(ad._detect_provider_ancestor_from_lineage([entry]))
