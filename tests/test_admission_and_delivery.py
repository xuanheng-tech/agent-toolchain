from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
TESTS = ROOT / "tests"
for _p in (SRC, TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from test_research_workspace import _FakeRclone, _FakeWCHostExecution

from agent_toolchain import agent_session as session_cli
from agent_toolchain import artifact_delivery as ad
from agent_toolchain import research_guard as guard
from agent_toolchain import research_workspace as rw
from agent_toolchain import workflow_health as health


def _git(repo: Path, *args: str) -> str:
    env = dict(
        os.environ,
        LC_ALL="C",
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TERMINAL_PROMPT="0",
    )
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return proc.stdout.strip()


def _hook_payload(tool_name: str, args: dict[str, object], cwd: str) -> dict[str, object]:
    return {
        "hookEventName": "PreToolUse",
        "conversationId": "conv-crs-1",
        "cwd": cwd,
        "toolCall": {"id": "call-1", "name": tool_name, "args": args},
    }


# These tests run the delivery/admission flows in-process; the host-terminal kernel facts
# (user namespace, agent ancestry) describe the test runner, not the flows under test.
_HOST_TERMINAL = mock.patch(
    "agent_toolchain.artifact_delivery.host_terminal_violation", return_value=None
)


def setUpModule() -> None:
    _HOST_TERMINAL.start()


def tearDownModule() -> None:
    _HOST_TERMINAL.stop()


class AdmissionDeliveryAndRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="at-gov-test-")
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        self.state_root = self.root / "rw-state"
        self.data_root = self.root / "rw-data"
        self.gov_root = self.root / "gov-state"
        self.outbox_root = self.root / "outbox"
        self.fake_wc = _FakeWCHostExecution()
        self.fake_rclone = _FakeRclone()
        self.storage = rw.StorageConfig(
            state_root=self.state_root,
            data_root=self.data_root,
            wc_runner=self.fake_wc,
            rclone_runner=self.fake_rclone,
            skip_governed_wc_check_for_test=True,
        )

        # Create a clean synthetic Git repo for git-export and canonical-readonly tests.
        self.repo = self.root / "sample-repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-q")
        _git(self.repo, "config", "user.name", "Test")
        _git(self.repo, "config", "user.email", "test@example.invalid")
        (self.repo / "src").mkdir()
        (self.repo / "src" / "engine.py").write_text("def score():\n    return 42\n", encoding="utf-8")
        (self.repo / "README.md").write_text("# Sample Repo\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "-c", "commit.gpgsign=false", "commit", "-qm", "initial")

        # Create a sibling directory acting as a simulated linked worktree for managed-worktree tests.
        self.linked_wt = self.root / "linked-wt"
        self.linked_wt.mkdir()
        (self.linked_wt / "dev_report.md").write_text("# Dev Report\nAll checks passed.\n", encoding="utf-8")

        self.stub_rw_bin, self.valid_hooks_path = self._create_hook_fixture("valid")
        self.gov_cfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox_root,
            storage=self.storage,
            wc_describe_runner=self._fake_wc_describe,
            wc_status_runner=lambda _p: {"repository": {"writer_slots_remaining": 0}},
            agy_preflight_runner=lambda: {
                "agy_version": "1.5.18",
                "agy_realpath": "/usr/local/bin/agy",
                "hook_exe_realpath": str(self.stub_rw_bin.resolve()),
                "hook_fingerprint": guard.compute_agy_hook_fingerprint(
                    self.valid_hooks_path, self.stub_rw_bin
                ),
                "hooks_path": str(self.valid_hooks_path),
            },
        )

    def _fake_wc_describe(self, path: Path) -> dict[str, Any]:
        resolved = path.resolve(strict=False)
        if resolved == self.linked_wt.resolve(strict=False):
            return {
                "code": "WRITER_SESSION_DESCRIBED",
                "role": "feature",
                "allocation_id": "alloc-linked-001",
                "repository_path": str(self.repo.resolve()),
                "worktree_path": str(self.linked_wt.resolve()),
                "canonical_protected": False,
            }
        if resolved == self.repo.resolve(strict=False):
            return {
                "code": "WRITER_SESSION_DESCRIBED",
                "role": "canonical",
                "repository_path": str(self.repo.resolve()),
                "worktree_path": str(self.repo.resolve()),
                "canonical_protected": True,
            }
        return {"code": "OUTSIDE_CONTROLLER_GOVERNANCE"}

    def _create_hook_fixture(self, label: str) -> tuple[Path, Path]:
        rw_bin = self.root / f"stub-rw-{label}"
        rw_bin.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            f"sys.path.insert(0, {str(SRC)!r})\n"
            "from agent_toolchain.research_workspace import main\n"
            "raise SystemExit(main())\n",
            encoding="utf-8",
        )
        os.chmod(rw_bin, 0o755)
        hooks_path = self.root / f"hooks-{label}.json"
        hooks_path.write_text(
            json.dumps(
                {
                    "research-workspace-guard": {
                        "enabled": True,
                        "PreToolUse": [
                            {
                                "matcher": "*",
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
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        os.chmod(hooks_path, 0o600)
        return rw_bin, hooks_path

    def _create_stub_agy(self, name: str, body: str) -> Path:
        stub = self.root / name
        stub.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            "if sys.argv[1:] == ['--version']:\n"
            "    print('1.5.18')\n"
            "    raise SystemExit(0)\n"
            f"{body}\n",
            encoding="utf-8",
        )
        os.chmod(stub, 0o755)
        return stub

    def test_reusable_drive_grant_scoping_reuse_revocation_and_tamper_detection(self) -> None:
        # 1. Register scoped grant pinned to exact Folder ID; root & protected folder ID refused.
        reg = ad.register_drive_grant(
            self.gov_cfg,
            grant_id="grant-research-out",
            prefix="gdrive:research-out",
            folder_id="folder_id_valid_001",
            note="reusable research output dir",
        )
        self.assertTrue(reg["ok"])
        self.assertEqual(reg["grant"]["contract"], ad.DRIVE_GRANT_CONTRACT)
        self.assertEqual(reg["grant"]["grant"]["target_folder_id"], "folder_id_valid_001")

        # Whole-Drive root or protected ID MUST fail closed.
        for bad_prefix, bad_fid, expected_code in (
            ("gdrive:", "folder_id_valid_001", "INVALID_DRIVE_GRANT"),
            ("gdrive:legacy-u3", "1s3iKqVxDbxsiXeGGqJ4r6pu8g6kV5T2G", "DRIVE_PROTECTED_TARGET_DENIED"),
            ("gdrive:research-out", "wrong_fid_9999", "DRIVE_FOLDER_ID_MISMATCH"),
            ("gdrive:dup-parent", "dup_parent_1", "DRIVE_FOLDER_ID_AMBIGUOUS"),
        ):
            with self.subTest(bad_prefix=bad_prefix), self.assertRaises(ad.GovernanceError) as ctx:
                ad.register_drive_grant(
                    self.gov_cfg,
                    grant_id=f"bad-{expected_code.lower()[:12]}",
                    prefix=bad_prefix,
                    folder_id=bad_fid,
                )
            self.assertEqual(ctx.exception.code, expected_code)

        # 2. Subsequent task auto-reuses registered grant without re-authorizing whole Drive.
        matched = ad.find_matching_active_drive_grant(
            self.gov_cfg, prefix="gdrive:research-out", mode="research-workspace"
        )
        self.assertIsNotNone(matched)
        assert matched is not None
        self.assertEqual(matched["grant_id"], "grant-research-out")

        # Sibling directory outside grant prefix is NOT matched.
        self.assertIsNone(
            ad.find_matching_active_drive_grant(
                self.gov_cfg, prefix="gdrive:team/u3-2a-r1", mode="research-workspace"
            )
        )

        # 3. Tampered grant HMAC fails closed.
        gpath = self.gov_root / "grants" / "grant-research-out.json"
        orig = gpath.read_text(encoding="utf-8")
        try:
            tampered = json.loads(orig)
            tampered["grant"]["allowed_prefix"] = "team/u3-2a-r1"
            gpath.write_text(json.dumps(tampered), encoding="utf-8")
            os.chmod(gpath, 0o600)
            with self.assertRaises(ad.GovernanceError) as ctx_t:
                ad.load_and_verify_drive_grant(self.gov_cfg, "grant-research-out")
            self.assertIn(ctx_t.exception.code, {"GRANT_INTEGRITY_VIOLATION", "GRANT_AUTH_INVALID"})
        finally:
            gpath.write_text(orig, encoding="utf-8")
            os.chmod(gpath, 0o600)

        # 4. Revoked grant blocks subsequent reuse.
        rev = ad.revoke_drive_grant(self.gov_cfg, "grant-research-out", reason="expired")
        self.assertEqual(rev["grant"]["status"], "REVOKED")
        with self.assertRaises(ad.GovernanceError) as ctx_rev:
            ad.load_and_verify_drive_grant(self.gov_cfg, "grant-research-out", require_active=True)
        self.assertEqual(ctx_rev.exception.code, "DRIVE_GRANT_REVOKED")

    def test_admission_mode_selection_ambiguity_degraded_delivery_and_zero_writer_slots(self) -> None:
        ad.register_drive_grant(
            self.gov_cfg,
            grant_id="grant-out",
            prefix="gdrive:research-out",
            folder_id="folder_id_valid_001",
        )

        # 1. Ambiguous task nature fails closed (never auto-escalates or guesses unsafe mode).
        amb = ad.evaluate_readiness(self.gov_cfg, client_id="agy", repo_path=self.repo)
        self.assertFalse(amb["ok"])
        self.assertEqual(amb["research_execution_readiness"], "BLOCKED")
        self.assertEqual(amb["research_blockers"][0]["code"], "ADMISSION_MODE_AMBIGUOUS")

        # 2. Mode/capability mismatch refused (compute cannot run in canonical-readonly; repo-write cannot run in research-workspace).
        mm1 = ad.evaluate_readiness(
            self.gov_cfg,
            client_id="agy",
            mode="canonical-readonly",
            needs_compute=True,
            repo_path=self.repo,
        )
        self.assertEqual(mm1["research_blockers"][0]["code"], "MODE_CAPABILITY_MISMATCH")
        mm2 = ad.evaluate_readiness(
            self.gov_cfg,
            client_id="agy",
            mode="research-workspace",
            needs_repo_write=True,
            repo_path=self.repo,
        )
        self.assertEqual(mm2["research_blockers"][0]["code"], "MODE_CAPABILITY_MISMATCH")

        # 3. writer_slots_remaining=0 STILL admits research-workspace with git-export + reusable Drive grant!
        admitted_rw = ad.admit_task(
            self.gov_cfg,
            task_id="task-rw-zero-slots",
            client_id="agy",
            needs_compute=True,
            needs_repo_read=True,
            repo_path=self.repo,
            delivery_required=True,
            drive_grant_prefix="gdrive:research-out",
            destination="gdrive:research-out/reports",
        )
        self.assertTrue(admitted_rw["ok"])
        task_rw = admitted_rw["task"]
        self.assertEqual(task_rw["task_mode"], "research-workspace")
        self.assertFalse(task_rw["resource_admission"]["requires_writer_slot"])
        self.assertEqual(task_rw["resource_admission"]["observed_writer_slots_remaining"], 0)
        self.assertTrue(task_rw["artifact_delivery"]["reused_existing_grant"])
        self.assertEqual(task_rw["artifact_delivery"]["drive_grant_id"], "grant-out")
        self.assertEqual(task_rw["readiness_snapshot"]["research_execution_readiness"], "READY")
        self.assertEqual(task_rw["readiness_snapshot"]["artifact_delivery_readiness"], "READY")

        # Verify workspace was auto-registered with audited git-export and delivers cleanly!
        ws_dir = Path(task_rw["research_workspace_scope"]["work_dir"])
        report = ws_dir / "investigation.md"
        report.write_text("# Investigation\nFindings confirmed.\n", encoding="utf-8")
        sub = ad.submit_task_artifact(self.gov_cfg, task_id="task-rw-zero-slots", source="investigation.md")
        did = sub["delivery"]["delivery_id"]
        dry = ad.execute_delivery(self.gov_cfg, delivery_id=did, dry_run=True)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["receipt"]["status"], "DRY_RUN")
        real = ad.execute_delivery(self.gov_cfg, delivery_id=did, dry_run=False)
        self.assertEqual(real["status"], "VERIFIED_DELIVERED")
        self.assertTrue(real["receipt"]["verified_files"][0]["drive_url"].startswith("https://drive.google.com/file/d/"))

        # Linked task obligation is now cleared!
        updated_task = ad.load_and_verify_task(self.gov_cfg, "task-rw-zero-slots")
        self.assertFalse(updated_task["artifact_delivery"]["pending_obligation"])
        self.assertEqual(updated_task["artifact_delivery"]["completed_delivery_id"], did)

        # 4. Degraded delivery readiness separated from research readiness at startup!
        degraded_cfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox_root,
            storage=self.storage,
            wc_describe_runner=self._fake_wc_describe,
            wc_status_runner=lambda _p: {"repository": {"writer_slots_remaining": 0}},
            agy_preflight_runner=self.gov_cfg.agy_preflight_runner,
            rclone_available_check=lambda: (False, None),
        )
        deg = ad.admit_task(
            degraded_cfg,
            task_id="task-degraded-dlv",
            client_id="agy",
            mode="canonical-readonly",
            repo_path=self.repo,
            delivery_required=True,
            drive_grant_id="grant-out",
        )
        self.assertEqual(deg["readiness"]["research_execution_readiness"], "READY")
        self.assertEqual(deg["readiness"]["artifact_delivery_readiness"], "DEGRADED_DEFERRED")
        self.assertTrue(deg["readiness"]["degraded_delivery"])
        self.assertTrue(deg["task"]["artifact_delivery"]["pending_obligation"])

        # Strict `--require-delivery-ready` blocks admission when delivery is degraded.
        with self.assertRaises(ad.GovernanceError) as ctx_strict:
            ad.admit_task(
                degraded_cfg,
                task_id="task-strict-dlv",
                client_id="agy",
                mode="canonical-readonly",
                repo_path=self.repo,
                delivery_required=True,
                drive_grant_id="grant-out",
                require_delivery_ready=True,
            )
        self.assertEqual(ctx_strict.exception.code, "DELIVERY_NOT_READY")

    def test_managed_worktree_and_canonical_readonly_delivery_and_guard_enforcement(self) -> None:
        ad.register_drive_grant(
            self.gov_cfg,
            grant_id="grant-team",
            prefix="gdrive:team/u3-2a-r1",
            folder_id="folder_id_valid_002",
        )

        # 1. Managed Worktree: delivers dev report without touching WC lease or repo metadata.
        ad_wt = ad.admit_task(
            self.gov_cfg,
            task_id="task-wt-dev",
            client_id="agy",
            needs_repo_write=True,
            worktree_path=self.linked_wt,
            delivery_required=True,
            drive_grant_id="grant-team",
            destination="gdrive:team/u3-2a-r1/dev",
        )
        self.assertEqual(ad_wt["task"]["task_mode"], "managed-worktree")
        self.assertEqual(ad_wt["task"]["repository_scope"]["allocation_id"], "alloc-linked-001")
        sub_wt = ad.submit_task_artifact(self.gov_cfg, task_id="task-wt-dev", source="dev_report.md")
        res_wt = ad.execute_delivery(self.gov_cfg, delivery_id=sub_wt["delivery"]["delivery_id"])
        self.assertEqual(res_wt["status"], "VERIFIED_DELIVERED")
        self.assertEqual(self.fake_wc.calls, [["--action", "inspect"]])  # Zero writer-lease mutation calls!

        # Managed worktree MUST refuse canonical checkout at admission!
        with self.assertRaises(ad.GovernanceError) as ctx_can_wt:
            ad.admit_task(
                self.gov_cfg,
                task_id="task-wt-bad-can",
                client_id="agy",
                needs_repo_write=True,
                worktree_path=self.repo,
            )
        self.assertEqual(ctx_can_wt.exception.code, "CANONICAL_WRITE_FORBIDDEN")

        # 2. Canonical Read-only: guarded AGY session reads repo, writes ONLY outbox, routes rclone through the inner sandbox.
        ad_crs = ad.admit_task(
            self.gov_cfg,
            task_id="task-crs-audit",
            client_id="agy",
            needs_repo_read=True,
            needs_repo_write=False,
            needs_compute=False,
            needs_public_data=False,
            repo_path=self.repo,
            delivery_required=True,
            drive_grant_id="grant-team",
            destination="gdrive:team/u3-2a-r1/audit",
        )
        self.assertEqual(ad_crs["task"]["task_mode"], "canonical-readonly")
        outbox_dir = Path(ad_crs["task"]["write_scope"]["outbox_dir"])
        self.assertTrue(outbox_dir.is_dir())

        probe_out = self.root / "crs_probe.json"
        other_wt = self.root / "other-wt-secret.txt"
        other_wt.write_text("other worktree data\n", encoding="utf-8")
        stub_agy = self._create_stub_agy(
            "stub-agy-crs",
            body=(
                "import json, os, pathlib, sys\n"
                f"sys.path.insert(0, {str(SRC)!r})\n"
                "from agent_toolchain import artifact_delivery as ad, research_guard as guard, research_workspace as rw\n"
                f"storage = rw.StorageConfig(state_root=pathlib.Path({str(self.state_root)!r}), data_root=pathlib.Path({str(self.data_root)!r}))\n"
                f"gcfg = guard.GuardConfig(storage=storage, agy_hooks_path=pathlib.Path({str(self.valid_hooks_path)!r}))\n"
                f"outbox = pathlib.Path({str(outbox_dir)!r})\n"
                f"repo = pathlib.Path({str(self.repo.resolve())!r})\n"
                "allow_read_repo = guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': str(repo), 'toolCall': {'name': 'read_file', 'args': {'Path': str(repo / 'README.md')}}}, config=gcfg)\n"
                "deny_write_repo = guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': str(repo), 'toolCall': {'name': 'write_file', 'args': {'Path': str(repo / 'hack.txt'), 'Content': 'x'}}}, config=gcfg)\n"
                f"deny_read_other = guard.evaluate_pretool_hook({{'hookEventName': 'PreToolUse', 'cwd': str(repo), 'toolCall': {{'name': 'read_file', 'args': {{'Path': {str(other_wt)!r}}}}}}}, config=gcfg)\n"
                "allow_write_outbox = guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': str(repo), 'toolCall': {'name': 'write_file', 'args': {'Path': str(outbox / 'audit.md'), 'Content': '# Audit'}}}, config=gcfg)\n"
                "allow_ro_git = guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': str(repo), 'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'git status --short'}}}, config=gcfg)\n"
                "allow_rclone = guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': str(repo), 'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'rclone listremotes'}}}, config=gcfg)\n"
                "deny_python = guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': str(repo), 'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'python3 -c \"print(1)\"'}}}, config=gcfg)\n"
                "deny_cat_etc = guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': str(repo), 'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'cat /etc/passwd'}}}, config=gcfg)\n"
                "# Also verify caller inside guarded canonical-readonly session CANNOT invoke host delivery directly!\n"
                f"gov_cfg = ad.GovernanceConfig(governance_root=pathlib.Path({str(self.gov_root)!r}), outbox_root=pathlib.Path({str(self.outbox_root)!r}), storage=storage)\n"
                "in_session_submit_err = None\n"
                "try:\n"
                "    ad.submit_task_artifact(gov_cfg, task_id='task-crs-audit', source='audit.md')\n"
                "except ad.GovernanceError as exc:\n"
                "    in_session_submit_err = exc.code\n"
                "(outbox / 'audit.md').write_text('# Canonical Audit Report\\nClean.\\n', encoding='utf-8')\n"
                f"pathlib.Path({str(probe_out)!r}).write_text(json.dumps({{\n"
                "    'allow_read_repo': allow_read_repo['decision'],\n"
                "    'deny_write_repo': deny_write_repo['decision'],\n"
                "    'deny_read_other': deny_read_other['decision'],\n"
                "    'allow_write_outbox': allow_write_outbox['decision'],\n"
                "    'allow_ro_git': allow_ro_git['decision'],\n"
                "    'allow_rclone': allow_rclone['decision'],\n"
                "    'deny_python': deny_python['decision'],\n"
                "    'deny_cat_etc': deny_cat_etc['decision'],\n"
                "    'in_session_submit_err': in_session_submit_err,\n"
                "}))\n"
            ),
        )
        dummy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dummy_sock.bind(("127.0.0.1", 0))
        unused_port = int(dummy_sock.getsockname()[1])
        dummy_sock.close()

        scfg = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_bin=stub_agy,
            agy_hooks_path=self.valid_hooks_path,
            expected_rw_bin=self.stub_rw_bin,
            expected_exe_realpath=os.path.realpath(sys.executable),
            upstream_model_proxy=("127.0.0.1", unused_port),
        )
        rc, dlv_res = session_cli.launch_admitted_task(
            task_id="task-crs-audit",
            deliver_source="audit.md",
            session_config=scfg,
            gov_config=self.gov_cfg,
        )
        self.assertEqual(rc, 0)
        assert dlv_res is not None
        self.assertEqual(dlv_res["status"], "VERIFIED_DELIVERED")
        obs = json.loads(probe_out.read_text(encoding="utf-8"))
        self.assertEqual(obs["allow_read_repo"], "allow")
        self.assertEqual(obs["deny_write_repo"], "deny")
        self.assertEqual(obs["deny_read_other"], "deny")
        self.assertEqual(obs["allow_write_outbox"], "allow")
        self.assertEqual(obs["allow_ro_git"], "allow")
        self.assertEqual(obs["allow_rclone"], "allow")
        self.assertEqual(obs["deny_python"], "deny")
        self.assertEqual(obs["deny_cat_etc"], "deny")
        self.assertEqual(obs["in_session_submit_err"], "UNTRUSTED_CALLER_CONTEXT")

        # Session files cleaned up after exit; canonical repo stays 100% clean.
        self.assertEqual(_git(self.repo, "status", "--short"), "")

    def test_legacy_adoption_idempotent_lost_receipt_overwrite_and_tamper_cases(self) -> None:
        ad.register_drive_grant(
            self.gov_cfg,
            grant_id="grant-portfolio",
            prefix="gdrive:research-out",
            folder_id="folder_id_valid_001",
        )

        # Create a legacy stranded report outside any repo.
        legacy_dir = self.root / "legacy-outputs"
        legacy_dir.mkdir()
        legacy_file = legacy_dir / "Legacy_Review_Report.md"
        content = b"# Legacy Review Report\nVerified findings.\n"
        legacy_file.write_bytes(content)
        exp_bytes = len(content)
        exp_sha = hashlib.sha256(content).hexdigest()
        exp_md5 = hashlib.md5(content, usedforsecurity=False).hexdigest()
        orig_mtime_ns = legacy_file.stat().st_mtime_ns

        # 1. Wrong hash or size at adoption fails closed!
        with self.assertRaises(ad.GovernanceError) as ctx_bad_sha:
            ad.adopt_legacy_artifact(
                self.gov_cfg,
                source_file=legacy_file,
                expected_bytes=exp_bytes,
                expected_sha256="f" * 64,
                origin_task_id="legacy-task-1",
                origin_session_id="legacy-sess-1",
                drive_grant_id="grant-portfolio",
            )
        self.assertEqual(ctx_bad_sha.exception.code, "ARTIFACT_IDENTITY_MISMATCH")

        # 2. Valid adoption preserves original file untouched & seals immutable 0400 copy.
        adopted = ad.adopt_legacy_artifact(
            self.gov_cfg,
            source_file=legacy_file,
            expected_bytes=exp_bytes,
            expected_sha256=exp_sha,
            expected_md5=exp_md5,
            origin_task_id="legacy-task-1",
            origin_session_id="legacy-sess-1",
            origin_client_id="agy",
            origin_mode="legacy-canonical-readonly",
            origin_source="sample-repo@HEAD",
            drive_grant_id="grant-portfolio",
            delivery_id="adopt-case-001",
        )
        self.assertEqual(adopted["delivery"]["status"], "ADOPTED_READY")
        self.assertEqual(legacy_file.read_bytes(), content)
        self.assertEqual(legacy_file.stat().st_mtime_ns, orig_mtime_ns)

        # 3. Post-adoption source replacement is detected and refused!
        legacy_file.write_bytes(b"# REPLACED CONTENT!\n")
        try:
            with self.assertRaises(ad.GovernanceError) as ctx_rep:
                ad.execute_delivery(self.gov_cfg, delivery_id="adopt-case-001")
            self.assertEqual(ctx_rep.exception.code, "ARTIFACT_SOURCE_REPLACED")
        finally:
            legacy_file.write_bytes(content)

        # 4. Simulated lost receipt: upload succeeded on remote, host crashed before saving receipt!
        # Simulate crash state: attempt_count=1, active_operation held by dead PID, remote already has exact object.
        self.fake_rclone.remote_files[("folder_id_valid_001", "")] = {
            "Legacy_Review_Report.md": {
                "Size": exp_bytes,
                "md5": exp_md5,
                "ID": "rem-lost-receipt-777",
            }
        }
        rec, key, mpath, _ap, _lp, _pd = ad.load_and_verify_delivery(self.gov_cfg, "adopt-case-001")
        rec["attempt_count"] = 1
        rec["status"] = "UPLOADING"
        rec["active_operation"] = {
            "receipt_id": "rcpt-crashed",
            "phase": "UPLOADING",
            "dry_run": False,
            "owner_process": {"pid": 999999, "boot_id": "dead-boot", "start_ticks": 1},
        }
        ad._sign_and_write_delivery(mpath, rec, key)

        # Executing before recover fails closed with DELIVERY_RECOVERY_REQUIRED!
        with self.assertRaises(ad.GovernanceError) as ctx_need_rec:
            ad.execute_delivery(self.gov_cfg, delivery_id="adopt-case-001")
        self.assertEqual(ctx_need_rec.exception.code, "DELIVERY_RECOVERY_REQUIRED")

        # Recover moves to PARTIAL_INTERRUPTED keeping attempt_count=1, then execute idempotently reconciles!
        rec_out = ad.recover_delivery(self.gov_cfg, "adopt-case-001")
        self.assertTrue(rec_out["recovered"])
        self.assertEqual(rec_out["status"], "PARTIAL_INTERRUPTED")
        self.assertEqual(rec_out["attempt_count"], 1)

        reconciled = ad.execute_delivery(self.gov_cfg, delivery_id="adopt-case-001")
        self.assertEqual(reconciled["status"], "VERIFIED_DELIVERED")
        self.assertTrue(reconciled["recovered_idempotently"])
        self.assertEqual(reconciled["receipt"]["verified_files"][0]["remote_id"], "rem-lost-receipt-777")
        self.assertEqual(self.fake_rclone.copy_calls, [])  # Zero overwrite/re-upload!

        # 5. Fresh delivery targeting an already-existing same-named remote file MUST be refused!
        ad.adopt_legacy_artifact(
            self.gov_cfg,
            source_file=legacy_file,
            expected_bytes=exp_bytes,
            expected_sha256=exp_sha,
            origin_task_id="legacy-task-2",
            origin_session_id="legacy-sess-2",
            drive_grant_id="grant-portfolio",
            delivery_id="adopt-fresh-conflict",
        )
        with self.assertRaises(ad.GovernanceError) as ctx_ov:
            ad.execute_delivery(self.gov_cfg, delivery_id="adopt-fresh-conflict")
        self.assertEqual(ctx_ov.exception.code, "DRIVE_OVERWRITE_REFUSED")

        # 6. Upload content remote MD5 mismatch MUST refuse to confirm success!
        other_file = legacy_dir / "Corrupt_Target.md"
        other_bytes = b"good local payload\n"
        other_file.write_bytes(other_bytes)
        ad.adopt_legacy_artifact(
            self.gov_cfg,
            source_file=other_file,
            expected_bytes=len(other_bytes),
            expected_sha256=hashlib.sha256(other_bytes).hexdigest(),
            origin_task_id="legacy-task-3",
            origin_session_id="legacy-sess-3",
            drive_grant_id="grant-portfolio",
            delivery_id="adopt-md5-mismatch",
        )
        self.fake_rclone.corrupt_md5_for.add("Corrupt_Target.md")
        try:
            with self.assertRaises(ad.GovernanceError) as ctx_mm:
                ad.execute_delivery(self.gov_cfg, delivery_id="adopt-md5-mismatch")
            self.assertEqual(ctx_mm.exception.code, "DRIVE_DELIVERY_VERIFICATION_FAILED")
            insp = ad.inspect_delivery(self.gov_cfg, "adopt-md5-mismatch")
            self.assertEqual(insp["delivery"]["status"], "VERIFICATION_FAILED")
        finally:
            self.fake_rclone.corrupt_md5_for.discard("Corrupt_Target.md")

    def test_security_negative_cases_traversal_symlinks_holdout_secrets_forged_receipts_and_clients(self) -> None:
        ad.register_drive_grant(
            self.gov_cfg,
            grant_id="grant-sec",
            prefix="gdrive:research-out",
            folder_id="folder_id_valid_001",
        )

        # 1. Symlink escape, hardlink, arbitrary /etc file, Holdout path, and sensitive content leaks refused!
        secret_file = self.root / "secret_leak.md"
        secret_file.write_text("BROKER_PASSWORD = supersecret123\n", encoding="utf-8")
        holdout_dir = self.root / "holdout"
        holdout_dir.mkdir()
        holdout_file = holdout_dir / "eval.csv"
        holdout_file.write_text("date,ret\n2026-01-01,0.01\n", encoding="utf-8")
        holdout_marker_file = self.root / "leaked_report.md"
        holdout_marker_file.write_text("HOLDOUT_SEALED_DATA\nrow1,row2\n", encoding="utf-8")
        sym_file = self.root / "escape_link.md"
        sym_file.symlink_to(self.root / "sample-repo" / "README.md")
        hl_orig = self.root / "hl_orig.md"
        hl_orig.write_text("hardlink test\n", encoding="utf-8")
        hl_dup = self.root / "hl_dup.md"
        os.link(hl_orig, hl_dup)

        for path_cand, expected_code in (
            (secret_file, "SENSITIVE_CONTENT_BLOCKED"),
            (holdout_file, "SENSITIVE_CONTENT_BLOCKED"),
            (holdout_marker_file, "SENSITIVE_CONTENT_BLOCKED"),
            (Path("/etc/hosts"), "ARTIFACT_OWNERSHIP_INVALID"),
            (sym_file, "DELIVER_SYMLINK_REFUSED"),
            (hl_dup, "DELIVER_HARDLINK_REFUSED"),
            (self.repo / "README.md", "GOVERNED_PATH_FORBIDDEN"),
        ):
            raw_b = path_cand.read_bytes() if path_cand.exists() else b"x"
            with self.subTest(path=str(path_cand)), self.assertRaises(ad.GovernanceError) as ctx_s:
                ad.adopt_legacy_artifact(
                    self.gov_cfg,
                    source_file=path_cand,
                    expected_bytes=len(raw_b),
                    expected_sha256=hashlib.sha256(raw_b).hexdigest(),
                    origin_task_id="sec-t",
                    origin_session_id="sec-s",
                    drive_grant_id="grant-sec",
                )
            self.assertEqual(ctx_s.exception.code, expected_code)

        # 2. Path traversal in submit_task_artifact refused!
        ad.admit_task(
            self.gov_cfg,
            task_id="task-sec-crs",
            client_id="agy",
            mode="canonical-readonly",
            repo_path=self.repo,
            delivery_required=True,
            drive_grant_id="grant-sec",
        )
        for bad_rel in ("../outside.txt", "/etc/passwd", ".git/config"):
            with self.assertRaises(ad.GovernanceError) as ctx_tr:
                ad.submit_task_artifact(self.gov_cfg, task_id="task-sec-crs", source=bad_rel)
            self.assertEqual(ctx_tr.exception.code, "DELIVER_INVALID_SOURCE")

        # 3. Forged task HMAC and forged delivery HMAC/receipt fail closed!
        tpath = self.gov_root / "tasks" / "task-sec-crs.json"
        orig_t = tpath.read_text(encoding="utf-8")
        try:
            td = json.loads(orig_t)
            td["task_mode"] = "managed-worktree"
            tpath.write_text(json.dumps(td), encoding="utf-8")
            os.chmod(tpath, 0o600)
            with self.assertRaises(ad.GovernanceError) as ctx_ft:
                ad.load_and_verify_task(self.gov_cfg, "task-sec-crs")
            self.assertEqual(ctx_ft.exception.code, "TASK_AUTH_INVALID")
        finally:
            tpath.write_text(orig_t, encoding="utf-8")
            os.chmod(tpath, 0o600)

        # 4. Formal lifecycle handoff works without in-session mode upgrade.
        ho = ad.handoff_task(
            self.gov_cfg,
            from_task_id="task-sec-crs",
            new_task_id="task-sec-rw-handed",
            to_mode="research-workspace",
            delivery_required=True,
            drive_grant_id="grant-sec",
        )
        self.assertEqual(ho["task"]["task_mode"], "research-workspace")
        self.assertEqual(ho["task"]["recovery"]["handoff_from_task_id"], "task-sec-crs")
        self.assertEqual(ad.load_and_verify_task(self.gov_cfg, "task-sec-crs")["state"], "HANDED_OFF")

        # 5. Cross-client policy: qoder-cn forbidden; codex/claude/grok pending_acceptance for research/canonical!
        for unaccepted in ("codex", "claude", "grok"):
            r_eval = ad.evaluate_readiness(
                self.gov_cfg, client_id=unaccepted, mode="research-workspace", repo_path=self.repo
            )
            self.assertEqual(r_eval["research_execution_readiness"], "BLOCKED")
            self.assertEqual(r_eval["research_blockers"][0]["code"], "CLIENT_UNSUPPORTED_FOR_RESEARCH_LAUNCH")
        q_eval = ad.evaluate_readiness(
            self.gov_cfg,
            client_id="qoder-cn",
            mode="research-workspace",
            repo_path=self.repo,
            delivery_required=True,
            drive_grant_id="grant-sec",
        )
        self.assertEqual(q_eval["research_blockers"][0]["code"], "CLIENT_FORBIDDEN")
        self.assertEqual(q_eval["delivery_blockers"][0]["code"], "CLIENT_FORBIDDEN")

        # 6. CLI `agent-session clients` & `readiness` work cleanly.
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = session_cli.main(["clients"], _gov_config=self.gov_cfg)
        self.assertEqual(rc, 0, err.getvalue())
        clients_json = json.loads(out.getvalue())
        self.assertEqual(clients_json["clients"]["agy"]["research_workspace_launch"], "supported")
        self.assertEqual(clients_json["clients"]["qoder-cn"]["artifact_delivery_bridge"], "forbidden")

        # 7. workflow_health detects unsafe governance_dir permissions.
        fake_home = self.root / "fake-home"
        gov_dir = fake_home / ".local" / "state" / "agent-toolchain" / "governance" / "v1"
        gov_dir.mkdir(parents=True, mode=0o700)
        os.chmod(gov_dir, 0o755)
        hres = health.research_workspace_state(home_dir=fake_home)
        self.assertEqual(hres["status"], "FAIL")
        self.assertFalse(hres["governance_dir"]["mode_ok"])

        # 8. Auth-failed canonical-readonly `--settings crs-settings-*` NEVER downgrades to normal allow!
        orphan_crs = rw.session_settings_path_for_id(
            self.state_root, "crs-missing-rec", prefix=rw.CANONICAL_SETTINGS_PREFIX
        )
        child_script = (
            "import json, pathlib, sys\n"
            f"sys.path.insert(0, {str(SRC)!r})\n"
            "from agent_toolchain import research_guard as guard, research_workspace as rw\n"
            f"storage = rw.StorageConfig(state_root=pathlib.Path({str(self.state_root)!r}), data_root=pathlib.Path({str(self.data_root)!r}))\n"
            "res = guard.evaluate_pretool_hook(\n"
            "    {'hookEventName': 'PreToolUse', 'cwd': '/tmp', 'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'rclone listremotes'}}},\n"
            "    config=guard.GuardConfig(storage=storage),\n"
            ")\n"
            "print(json.dumps(res))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", child_script, "--settings", str(orphan_crs)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res_crs = json.loads(proc.stdout)
        self.assertEqual(res_crs["decision"], "deny")
        self.assertIn("SESSION_AUTH_INVALID", res_crs["reason"])

        # 9. research-workspace deliver idempotent lost-receipt recovery works while preserving overwrite refusal!
        reg_ws = rw.register_workspace(
            config=self.storage,
            workspace_id="rws-idemp-1",
            drive_grant_prefix="gdrive:research-out",
            drive_folder_id="folder_id_valid_001",
        )
        wd = Path(reg_ws["workspace"]["work_dir"])
        rep = wd / "ws_report.md"
        rep_bytes = b"# Workspace Report\nIdempotent test.\n"
        rep.write_bytes(rep_bytes)
        rep_md5 = hashlib.md5(rep_bytes, usedforsecurity=False).hexdigest()

        # Simulate interrupted upload (in UPLOADING phase with matching files!) where remote already received the exact file!
        self.fake_rclone.remote_files[("folder_id_valid_001", "sub-idemp")] = {
            "ws_report.md": {"Size": len(rep_bytes), "md5": rep_md5, "ID": "rem-ws-idemp-1"}
        }
        rec_w, key_w, mp_w, _ap_w, _lp_w = rw.load_and_verify_workspace(
            self.storage, "rws-idemp-1", verify_readonly_snapshot=False
        )
        # First verify STAGING-phase interruption (recoverable_idempotent=False) CANNOT bypass overwrite refusal!
        rec_w["deliveries"].append(
            {
                "receipt_id": "dlv-staging-interrupted",
                "at": "2026-11-28T00:00:00+00:00",
                "source": "ws_report.md",
                "destination": "gdrive:research-out/sub-idemp",
                "dry_run": False,
                "status": "PARTIAL_INTERRUPTED",
                "phase_at_interrupt": "STAGING",
                "recoverable_idempotent": False,
                "files": [],
            }
        )
        rw._sign_and_write_manifest(mp_w, rec_w, key_w)
        with self.assertRaises(rw.WorkspaceError) as ctx_stage_refuse:
            rw.deliver_from_workspace(
                self.storage,
                "rws-idemp-1",
                source="ws_report.md",
                destination="gdrive:research-out/sub-idemp",
            )
        self.assertEqual(ctx_stage_refuse.exception.code, "DRIVE_OVERWRITE_REFUSED")

        # Now record genuine UPLOADING-phase interruption with exact staged file manifest -> reconciles idempotently!
        rec_w, key_w, mp_w, _ap_w, _lp_w = rw.load_and_verify_workspace(
            self.storage, "rws-idemp-1", verify_readonly_snapshot=False
        )
        rec_w["deliveries"].append(
            {
                "receipt_id": "dlv-interrupted",
                "at": "2026-11-28T00:01:00+00:00",
                "source": "ws_report.md",
                "destination": "gdrive:research-out/sub-idemp",
                "dry_run": False,
                "status": "PARTIAL_INTERRUPTED",
                "phase_at_interrupt": "UPLOADING",
                "recoverable_idempotent": True,
                "files": [
                    {
                        "relative_path": "ws_report.md",
                        "bytes": len(rep_bytes),
                        "sha256": hashlib.sha256(rep_bytes).hexdigest(),
                        "md5": rep_md5,
                    }
                ],
            }
        )
        rw._sign_and_write_manifest(mp_w, rec_w, key_w)
        res_idemp = rw.deliver_from_workspace(
            self.storage,
            "rws-idemp-1",
            source="ws_report.md",
            destination="gdrive:research-out/sub-idemp",
        )
        self.assertEqual(res_idemp["state"], "DELIVERED")
        self.assertTrue(res_idemp["receipt"]["recovered_idempotently"])

    def test_security_hardening_regressions_canonical_guard_outbox_delivery_and_recovery(self) -> None:
        ad.register_drive_grant(
            self.gov_cfg,
            grant_id="grant-hard-1",
            prefix="gdrive:research-out",
            folder_id="folder_id_valid_001",
        )
        ad.register_drive_grant(
            self.gov_cfg,
            grant_id="grant-hard-2",
            prefix="gdrive:team/u3-2a-r1",
            folder_id="folder_id_valid_002",
        )

        # 1. Canonical Read-only shell bypasses (#1, #2, #3, #5) MUST ALL FAIL CLOSED!
        ad_crs = ad.admit_task(
            self.gov_cfg,
            task_id="task-hard-crs",
            client_id="agy",
            mode="canonical-readonly",
            repo_path=self.repo,
            delivery_required=True,
            drive_grant_id="grant-hard-1",
        )
        outbox_dir = Path(ad_crs["task"]["write_scope"]["outbox_dir"])
        # Create a hardlink inside repo to test hardlink refusal in canonical guard (#5).
        hl_a = self.repo / "hl_src.txt"
        hl_b = self.repo / "hl_dup.txt"
        hl_a.write_text("hardlink inside repo\n", encoding="utf-8")
        os.link(hl_a, hl_b)
        self.addCleanup(lambda: (hl_a.unlink(missing_ok=True), hl_b.unlink(missing_ok=True)))

        # Run canonical-readonly guard probes inside a real launched stub AGY process so /proc
        # lineage + --settings + hook_fingerprint ALL pass, proving every denial comes from the
        # canonical command/path validator itself (NOT SESSION_AUTH_INVALID)!
        probe_file = self.root / "hard_crs_probe.json"
        forbidden_cmds = [
            "rg --pre sh README.md",
            "rg --pre=sh README.md",
            "git grep -O sh score",
            "git grep --open-files-in-pager=sh score",
            "./scripts/cat README.md",
            "/bin/cat README.md",
            "git symbolic-ref HEAD refs/heads/pwn",
            "git diff --no-index /etc/passwd README.md",
            "git blame --contents /etc/passwd README.md",
            "file -f /etc/passwd",
            "cat *",
            "cat .en*",
            "ls -la; id",
            "rg -e foo /etc/passwd",
            "cat hl_dup.txt",
        ]
        stub_hard = self._create_stub_agy(
            "stub-agy-hard-crs",
            body=(
                "import json, pathlib, sys\n"
                f"sys.path.insert(0, {str(SRC)!r})\n"
                "from agent_toolchain import research_guard as guard, research_workspace as rw\n"
                f"storage = rw.StorageConfig(state_root=pathlib.Path({str(self.state_root)!r}), data_root=pathlib.Path({str(self.data_root)!r}))\n"
                f"gcfg = guard.GuardConfig(storage=storage, agy_hooks_path=pathlib.Path({str(self.valid_hooks_path)!r}))\n"
                f"repo_s = {str(self.repo.resolve())!r}\n"
                f"bad_cmds = {forbidden_cmds!r}\n"
                "res = {\n"
                "    'bad': {c: guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': repo_s, 'toolCall': {'name': 'run_command', 'args': {'CommandLine': c}}}, config=gcfg) for c in bad_cmds},\n"
                "    'dual': guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': repo_s, 'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'git status --short', 'Cwd': repo_s, 'cwd': '/tmp'}}}, config=gcfg),\n"
                "    'bad_cwd': guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': '/tmp', 'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'git status --short'}}}, config=gcfg),\n"
                "    'ok_git': guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': repo_s, 'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'git status --short'}}}, config=gcfg),\n"
                "    'ok_rg': guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': repo_s, 'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'rg -n score src/engine.py'}}}, config=gcfg),\n"
                "}\n"
                f"pathlib.Path({str(probe_file)!r}).write_text(json.dumps(res))\n"
            ),
        )
        dummy_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dummy_s.bind(("127.0.0.1", 0))
        unused_p = int(dummy_s.getsockname()[1])
        dummy_s.close()
        hard_scfg = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_bin=stub_hard,
            agy_hooks_path=self.valid_hooks_path,
            expected_rw_bin=self.stub_rw_bin,
            expected_exe_realpath=os.path.realpath(sys.executable),
            upstream_model_proxy=("127.0.0.1", unused_p),
        )
        rc_h, _ = session_cli.launch_admitted_task(
            task_id="task-hard-crs",
            session_config=hard_scfg,
            gov_config=self.gov_cfg,
        )
        self.assertEqual(rc_h, 0)
        hard_obs = json.loads(probe_file.read_text(encoding="utf-8"))
        for bad_cmd in forbidden_cmds:
            with self.subTest(bad_cmd=bad_cmd):
                dec = hard_obs["bad"][bad_cmd]
                self.assertEqual(dec["decision"], "deny", f"expected deny for {bad_cmd!r}, got {dec}")
                self.assertNotIn("SESSION_AUTH_INVALID", dec.get("reason", ""))

        # Dual Cwd/cwd args and invalid/outside payload cwd MUST fail closed (#5).
        self.assertEqual(hard_obs["dual"]["decision"], "deny")
        self.assertNotIn("SESSION_AUTH_INVALID", hard_obs["dual"].get("reason", ""))
        self.assertEqual(hard_obs["bad_cwd"]["decision"], "deny")
        self.assertNotIn("SESSION_AUTH_INVALID", hard_obs["bad_cwd"].get("reason", ""))

        # Safe commands MUST be allowed AND rewritten via overwrite with pinned flags (#3).
        dec_ok = hard_obs["ok_git"]
        self.assertEqual(dec_ok["decision"], "allow", dec_ok)
        self.assertIn("overwrite", dec_ok)
        ow_cmd = dec_ok["overwrite"]["CommandLine"]
        self.assertIn("--no-optional-locks", ow_cmd)
        self.assertIn("core.fsmonitor=false", ow_cmd)
        self.assertIn("diff.external=", ow_cmd)
        self.assertIn("-C", ow_cmd)
        self.assertEqual(hard_obs["ok_rg"]["decision"], "allow", hard_obs["ok_rg"])
        self.assertIn("overwrite", hard_obs["ok_rg"])

        # 2. Unsafe canonical outbox paths rejected (#4).
        for bad_outbox in (self.repo / "src", self.state_root):
            with self.subTest(bad_outbox=str(bad_outbox)), self.assertRaises(session_cli.SessionError) as ctx_ob:
                session_cli._launch_governed_canonical_readonly(
                    client="agy",
                    target_path=self.repo,
                    outbox_dir=bad_outbox,
                    task_id=None,
                    session_id="crs-bad-ob",
                    client_args=[],
                    config=session_cli.SessionLaunchConfig(storage=self.storage),
                )
            self.assertEqual(ctx_ob.exception.code, "OUTBOX_UNSAFE")

        # 3. Concurrent canonical-readonly session_id collision refused (#10).
        ident = rw.current_process_identity()
        live_sid = "crs-live-conflict-001"
        settings_p = rw.session_settings_path_for_id(
            self.state_root, live_sid, prefix=rw.CANONICAL_SETTINGS_PREFIX
        )
        rw.ensure_authority_key(self.state_root)
        session_cli._write_locked_settings_file(settings_p)
        rw.write_session_record(
            self.storage,
            {
                "session_id": live_sid,
                "session_mode": "canonical-readonly",
                "task_id": "task-hard-crs",
                "client_id": "agy",
                "pid": ident["pid"],
                "boot_id": ident["boot_id"],
                "start_ticks": ident["start_ticks"],
                "exe_realpath": os.path.realpath(sys.executable),
                "canonical_root": str(self.repo.resolve()),
                "outbox_dir": str(outbox_dir),
                "settings_path": str(settings_p),
                "hook_fingerprint": guard.compute_agy_hook_fingerprint(
                    self.valid_hooks_path, self.stub_rw_bin
                ),
                "hook_exe_realpath": str(self.stub_rw_bin.resolve()),
            },
        )
        self.addCleanup(lambda: rw.remove_session_record(self.storage, live_sid))
        with self.assertRaises(session_cli.SessionError) as ctx_dup_sid:
            session_cli._launch_governed_canonical_readonly(
                client="agy",
                target_path=self.repo,
                outbox_dir=outbox_dir,
                task_id="task-hard-crs",
                session_id=live_sid,
                client_args=[],
                config=session_cli.SessionLaunchConfig(
                    storage=self.storage,
                    agy_bin=self._create_stub_agy("stub-agy-dup", "raise SystemExit(0)"),
                    agy_hooks_path=self.valid_hooks_path,
                    expected_rw_bin=self.stub_rw_bin,
                ),
            )
        self.assertEqual(ctx_dup_sid.exception.code, "SESSION_ACTIVE_CONFLICT")
        # Live session record MUST NOT be deleted by the rejected second launcher!
        self.assertTrue((self.state_root / "sessions" / f"{live_sid}.json").exists())
        rw.remove_session_record(self.storage, live_sid)

        # 4. Auto-derived workspace_id collision resistance + explicit reuse mismatch refusal (#8).
        t_a = ad.admit_task(
            self.gov_cfg, task_id="task.col", client_id="agy", needs_compute=True, repo_path=self.repo
        )
        t_b = ad.admit_task(
            self.gov_cfg, task_id="task_col", client_id="agy", needs_compute=True, repo_path=self.repo
        )
        self.assertNotEqual(
            t_a["task"]["research_workspace_scope"]["workspace_id"],
            t_b["task"]["research_workspace_scope"]["workspace_id"],
        )
        existing_wid = t_a["task"]["research_workspace_scope"]["workspace_id"]
        with self.assertRaises(ad.GovernanceError) as ctx_ws_mut:
            ad.admit_task(
                self.gov_cfg,
                task_id="task-attach-escalate",
                client_id="agy",
                mode="research-workspace",
                workspace_id=existing_wid,
                network_profile="public-data",
                allow_domains=["pypi.org"],
            )
        self.assertEqual(ctx_ws_mut.exception.code, "WORKSPACE_GRANT_MISMATCH")

        # 5. submit_task_artifact refuses overriding bound Drive grant (#9).
        (outbox_dir / "note.md").write_text("# Clean Note\nNo secrets.\n", encoding="utf-8")
        with self.assertRaises(ad.GovernanceError) as ctx_ovr:
            ad.submit_task_artifact(
                self.gov_cfg,
                task_id="task-hard-crs",
                source="note.md",
                drive_grant_id="grant-hard-2",
            )
        self.assertEqual(ctx_ovr.exception.code, "DRIVE_DESTINATION_OUT_OF_SCOPE")

        # 6. adopt_legacy_artifact normalizes client_id (#11) & allow_missing_source (#7).
        adopt_dir = self.root / "adopt-hard"
        adopt_dir.mkdir()
        af = adopt_dir / "report.md"
        af_bytes = b"# Report\nMentioning benign key=value in prose is fine.\n"
        af.write_bytes(af_bytes)
        af_sha = hashlib.sha256(af_bytes).hexdigest()
        for bad_cid, exp_c in ((" QODER-CN ", "CLIENT_FORBIDDEN"), ("unknown-bot", "INVALID_PROVENANCE")):
            with self.assertRaises(ad.GovernanceError) as ctx_c:
                ad.adopt_legacy_artifact(
                    self.gov_cfg,
                    source_file=af,
                    expected_bytes=len(af_bytes),
                    expected_sha256=af_sha,
                    origin_task_id="ot-1",
                    origin_session_id="os-1",
                    origin_client_id=bad_cid,
                    drive_grant_id="grant-hard-1",
                )
            self.assertEqual(ctx_c.exception.code, exp_c)

        # Valid adoption + test allow_missing_source=True STILL rejects replaced existing file (#7)!
        adopted = ad.adopt_legacy_artifact(
            self.gov_cfg,
            source_file=af,
            expected_bytes=len(af_bytes),
            expected_sha256=af_sha,
            origin_task_id="ot-2",
            origin_session_id="os-2",
            origin_client_id=" AGY ",
            drive_grant_id="grant-hard-1",
            destination="gdrive:research-out/hard-adopt",
            delivery_id="adopt-hard-001",
        )
        self.assertEqual(adopted["delivery"]["client_id"], "agy")
        af.write_bytes(b"TAMPERED AFTER ADOPTION!\n")
        with self.assertRaises(ad.GovernanceError) as ctx_still_caught:
            ad.execute_delivery(self.gov_cfg, delivery_id="adopt-hard-001", allow_missing_source=True)
        self.assertEqual(ctx_still_caught.exception.code, "ARTIFACT_SOURCE_REPLACED")
        # Deleting the original file is allowed ONLY when allow_missing_source=True!
        af.unlink()
        with self.assertRaises(ad.GovernanceError) as ctx_missing_strict:
            ad.execute_delivery(self.gov_cfg, delivery_id="adopt-hard-001", allow_missing_source=False)
        self.assertEqual(ctx_missing_strict.exception.code, "ARTIFACT_SOURCE_REPLACED")
        res_del_ok = ad.execute_delivery(self.gov_cfg, delivery_id="adopt-hard-001", allow_missing_source=True)
        self.assertEqual(res_del_ok["status"], "VERIFIED_DELIVERED")

        # 7. Multi-file partial retry recovery (#12) & duplicate remote Drive entry refusal (#13).
        bundle_dir = outbox_dir / "bundle"
        bundle_dir.mkdir()
        b1 = b"part one\n"
        b2 = b"part two\n"
        (bundle_dir / "a.md").write_bytes(b1)
        (bundle_dir / "b.md").write_bytes(b2)
        sub_b = ad.submit_task_artifact(
            self.gov_cfg,
            task_id="task-hard-crs",
            source="bundle",
            destination="gdrive:research-out/partial-bundle",
            delivery_id="dlv-partial-bundle",
        )
        self.assertEqual(len(sub_b["delivery"]["files"]), 2)
        # Simulate prior attempt where only a.md landed on remote and b.md was missing.
        self.fake_rclone.remote_files[("folder_id_valid_001", "partial-bundle")] = {
            "a.md": {"Size": len(b1), "md5": hashlib.md5(b1, usedforsecurity=False).hexdigest(), "ID": "rem-a1"}
        }
        rec_b, key_b, mp_b, _ap_b, _lp_b, _pd_b = ad.load_and_verify_delivery(self.gov_cfg, "dlv-partial-bundle")
        rec_b["attempt_count"] = 1
        rec_b["status"] = "PARTIAL_FAILED"
        ad._sign_and_write_delivery(mp_b, rec_b, key_b)
        res_resume = ad.execute_delivery(self.gov_cfg, delivery_id="dlv-partial-bundle")
        self.assertEqual(res_resume["status"], "VERIFIED_DELIVERED")
        self.assertEqual(len(res_resume["receipt"]["verified_files"]), 2)

        # Duplicate remote Drive paths MUST raise DRIVE_REMOTE_AMBIGUOUS (#13).
        dup_file = outbox_dir / "dup_doc.md"
        dup_file.write_bytes(b"# Duplicate Check\n")
        sub_dup = ad.submit_task_artifact(
            self.gov_cfg,
            task_id="task-hard-crs",
            source="dup_doc.md",
            destination="gdrive:research-out/dup-target",
            delivery_id="dlv-dup-remote",
        )
        self.assertEqual(sub_dup["delivery"]["status"], "SUBMITTED")
        orig_runner = self.storage.rclone_runner
        dup_storage = rw.StorageConfig(
            state_root=self.state_root,
            data_root=self.data_root,
            wc_runner=self.fake_wc,
            rclone_runner=lambda args: (
                (0, json.dumps([
                    {"Path": "dup_doc.md", "Name": "dup_doc.md", "IsDir": False, "Size": 18, "ID": "id1", "Hashes": {"md5": "aaa"}},
                    {"Path": "dup_doc.md", "Name": "dup_doc.md", "IsDir": False, "Size": 18, "ID": "id2", "Hashes": {"md5": "bbb"}},
                ]), "")
                if args[:1] == ["lsjson"] and "--files-only" in args
                else orig_runner(args)
            ),
            skip_governed_wc_check_for_test=True,
        )
        dup_cfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox_root,
            storage=dup_storage,
            wc_describe_runner=self._fake_wc_describe,
            wc_status_runner=self.gov_cfg.wc_status_runner,
            agy_preflight_runner=self.gov_cfg.agy_preflight_runner,
        )
        with self.assertRaises(ad.GovernanceError) as ctx_dup:
            ad.execute_delivery(dup_cfg, delivery_id="dlv-dup-remote")
        self.assertEqual(ctx_dup.exception.code, "DRIVE_REMOTE_AMBIGUOUS")

        # Tampered sealed payload directory mode (0700 vs 0500) fails closed (#15).
        _dd, _mp_d, _ap_d, _lp_d, pdir_dup = ad._delivery_paths(self.gov_root, "dlv-dup-remote")
        os.chmod(pdir_dup, 0o700)
        try:
            with self.assertRaises(ad.GovernanceError) as ctx_perm:
                ad.inspect_delivery(self.gov_cfg, "dlv-dup-remote")
            self.assertEqual(ctx_perm.exception.code, "ARTIFACT_CONTENT_MODIFIED")
        finally:
            os.chmod(pdir_dup, 0o500)

        # 8. HANDED_OFF task cannot be launched or handed off a second time (#17).
        ho_1 = ad.handoff_task(
            self.gov_cfg,
            from_task_id="task-hard-crs",
            new_task_id="task-hard-ho-1",
            to_mode="research-workspace",
            delivery_required=True,
        )
        self.assertEqual(ho_1["task"]["task_mode"], "research-workspace")
        with self.assertRaises(ad.GovernanceError) as ctx_ho2:
            ad.handoff_task(
                self.gov_cfg,
                from_task_id="task-hard-crs",
                new_task_id="task-hard-ho-2",
                to_mode="research-workspace",
            )
        self.assertEqual(ctx_ho2.exception.code, "TASK_ALREADY_HANDED_OFF")
        with self.assertRaises(session_cli.SessionError) as ctx_launch_ho:
            session_cli.launch_admitted_task(
                task_id="task-hard-crs",
                session_config=session_cli.SessionLaunchConfig(storage=self.storage),
                gov_config=self.gov_cfg,
            )
        self.assertEqual(ctx_launch_ho.exception.code, "TASK_HANDED_OFF")

    def test_drive_grant_revocation_blocks_direct_workspace_deliver_after_admit(self) -> None:
        # HIGH-19: revoking drive-grant/v1 blocks direct `research-workspace deliver` on admitted workspaces.
        ad.register_drive_grant(
            self.gov_cfg,
            grant_id="grant-rev-direct",
            prefix="gdrive:research-out",
            folder_id="folder_id_valid_001",
        )
        admitted = ad.admit_task(
            self.gov_cfg,
            task_id="task-rev-ws-direct",
            client_id="agy",
            needs_compute=True,
            needs_repo_read=True,
            repo_path=self.repo,
            delivery_required=True,
            drive_grant_id="grant-rev-direct",
            destination="gdrive:research-out/sub-rev",
        )
        wid = admitted["task"]["research_workspace_scope"]["workspace_id"]
        ws_dir = Path(admitted["task"]["research_workspace_scope"]["work_dir"])
        (ws_dir / "report.md").write_text("# Report\nReady for delivery.\n", encoding="utf-8")

        ws_rec = rw.inspect_workspace(self.storage, wid)["workspace"]
        auth_ref = ws_rec["grant"]["drive_delivery_grant"].get("authority_ref")
        self.assertIsInstance(auth_ref, dict)
        self.assertEqual(auth_ref["kind"], ad.DRIVE_GRANT_CONTRACT)
        self.assertEqual(auth_ref["grant_id"], "grant-rev-direct")

        # Revoke the parent drive-grant/v1 -> direct workspace delivery MUST fail closed!
        ad.revoke_drive_grant(self.gov_cfg, "grant-rev-direct", reason="security revocation")
        with self.assertRaises(rw.WorkspaceError) as ctx_rev:
            rw.deliver_from_workspace(
                self.storage,
                wid,
                source="report.md",
                destination="gdrive:research-out/sub-rev",
            )
        self.assertEqual(ctx_rev.exception.code, "DRIVE_GRANT_REVOKED")

        # HIGH-19 (one-off bypass prevention): omitting --drive-grant-id with --drive-grant-prefix + --drive-folder-id
        # for a revoked (remote, target_folder_id) MUST also fail closed at adopt/submit AND at execute_delivery!
        legacy_dir = self.root / "rev-oneoff"
        legacy_dir.mkdir()
        lf = legacy_dir / "oneoff.md"
        lf_bytes = b"# One-off Bypass Attempt\n"
        lf.write_bytes(lf_bytes)
        with self.assertRaises(ad.GovernanceError) as ctx_oo:
            ad.adopt_legacy_artifact(
                self.gov_cfg,
                source_file=lf,
                expected_bytes=len(lf_bytes),
                expected_sha256=hashlib.sha256(lf_bytes).hexdigest(),
                origin_task_id="oo-task",
                origin_session_id="oo-sess",
                drive_grant_prefix="gdrive:research-out",
                drive_folder_id="folder_id_valid_001",
            )
        self.assertEqual(ctx_oo.exception.code, "DRIVE_GRANT_REVOKED")

        # Also test a one-off delivery created BEFORE a grant for the same folder_id was registered & revoked.
        lf2 = legacy_dir / "oneoff_pre.md"
        lf2_bytes = b"# Pre-existing One-off\n"
        lf2.write_bytes(lf2_bytes)
        adopted_pre = ad.adopt_legacy_artifact(
            self.gov_cfg,
            source_file=lf2,
            expected_bytes=len(lf2_bytes),
            expected_sha256=hashlib.sha256(lf2_bytes).hexdigest(),
            origin_task_id="oo-task-2",
            origin_session_id="oo-sess-2",
            drive_grant_prefix="gdrive:team/u3-2a-r1",
            drive_folder_id="folder_id_valid_002",
            delivery_id="dlv-oneoff-pre-rev",
        )
        self.assertIsNone(adopted_pre["delivery"]["drive_grant_id"])
        ad.register_drive_grant(
            self.gov_cfg,
            grant_id="grant-team-rev",
            prefix="gdrive:team/u3-2a-r1",
            folder_id="folder_id_valid_002",
        )
        ad.revoke_drive_grant(self.gov_cfg, "grant-team-rev", reason="revoked after submit")
        with self.assertRaises(ad.GovernanceError) as ctx_ex_rev:
            ad.execute_delivery(self.gov_cfg, delivery_id="dlv-oneoff-pre-rev")
        self.assertEqual(ctx_ex_rev.exception.code, "DRIVE_GRANT_REVOKED")

    def test_canonical_readonly_pinned_ref_subpath_enforcement_and_workspace_git_export_match(self) -> None:
        # Create a 2-commit repo with `src/engine.py`, `docs/guide.md`, and `README.md`.
        first_oid = _git(self.repo, "rev-parse", "HEAD")
        (self.repo / "docs").mkdir()
        (self.repo / "docs" / "guide.md").write_text("# Guide\nRestricted sibling doc.\n", encoding="utf-8")
        (self.repo / "src" / "engine.py").write_text("def score():\n    return 99\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "-c", "commit.gpgsign=false", "commit", "-qm", "second commit")
        head_oid = _git(self.repo, "rev-parse", "HEAD")
        self.assertNotEqual(first_oid, head_oid)

        # HIGH-20: canonical-readonly refuses non-HEAD --repo-ref and records inspection_mode.
        ev_head = ad.evaluate_readiness(
            self.gov_cfg,
            client_id="agy",
            mode="canonical-readonly",
            repo_path=self.repo,
            repo_ref="HEAD",
            repo_subpath="src",
        )
        self.assertEqual(ev_head["research_execution_readiness"], "READY")
        self.assertEqual(ev_head["repository_scope"]["inspection_mode"], "live_working_tree")
        self.assertEqual(ev_head["repository_scope"]["commit_oid"], head_oid)

        ev_pinned = ad.evaluate_readiness(
            self.gov_cfg,
            client_id="agy",
            mode="canonical-readonly",
            repo_path=self.repo,
            repo_ref=first_oid,
        )
        self.assertEqual(ev_pinned["research_execution_readiness"], "BLOCKED")
        self.assertEqual(
            ev_pinned["research_blockers"][0]["code"],
            "CANONICAL_PINNED_REF_REQUIRES_RESEARCH_WORKSPACE",
        )
        with self.assertRaises(ad.GovernanceError) as ctx_pin:
            ad.admit_task(
                self.gov_cfg,
                task_id="task-crs-pinned-ref",
                client_id="agy",
                mode="canonical-readonly",
                repo_path=self.repo,
                repo_ref=first_oid,
            )
        self.assertEqual(ctx_pin.exception.code, "CANONICAL_PINNED_REF_REQUIRES_RESEARCH_WORKSPACE")

        # Research-workspace mode uses pinned_git_export and accepts historical refs.
        ev_rw = ad.evaluate_readiness(
            self.gov_cfg,
            client_id="agy",
            mode="research-workspace",
            repo_path=self.repo,
            repo_ref=first_oid,
            repo_subpath="src",
        )
        self.assertEqual(ev_rw["research_execution_readiness"], "READY")
        self.assertEqual(ev_rw["repository_scope"]["inspection_mode"], "pinned_git_export")
        self.assertEqual(ev_rw["repository_scope"]["commit_oid"], first_oid)

        # HIGH-20: canonical-readonly enforces repo_subpath across read_file, rg, git show, git diff, git cat-file.
        ad_sub = ad.admit_task(
            self.gov_cfg,
            task_id="task-crs-subpath",
            client_id="agy",
            mode="canonical-readonly",
            repo_path=self.repo,
            repo_subpath="src",
        )
        self.assertEqual(ad_sub["task"]["repository_scope"]["subpath"], "src")
        self.assertEqual(ad_sub["task"]["repository_scope"]["inspection_mode"], "live_working_tree")

        probe_sub = self.root / "crs_subpath_probe.json"
        repo_s = str(self.repo.resolve())
        src_s = str((self.repo / "src").resolve())
        readme_blob_oid = _git(self.repo, "rev-parse", "HEAD:README.md")
        root_tree_oid = _git(self.repo, "rev-parse", "HEAD^{tree}")
        docs_tree_oid = _git(self.repo, "rev-parse", "HEAD:docs")
        stub_sub = self._create_stub_agy(
            "stub-agy-crs-subpath",
            body=(
                "import json, os, pathlib, sys\n"
                f"sys.path.insert(0, {str(SRC)!r})\n"
                "from agent_toolchain import research_guard as guard, research_workspace as rw\n"
                f"storage = rw.StorageConfig(state_root=pathlib.Path({str(self.state_root)!r}), data_root=pathlib.Path({str(self.data_root)!r}))\n"
                f"gcfg = guard.GuardConfig(storage=storage, agy_hooks_path=pathlib.Path({str(self.valid_hooks_path)!r}))\n"
                f"repo_s = {repo_s!r}\n"
                f"src_s = {src_s!r}\n"
                f"readme_blob = {readme_blob_oid!r}\n"
                f"root_tree = {root_tree_oid!r}\n"
                f"docs_tree = {docs_tree_oid!r}\n"
                "def call_read(p):\n"
                "    return guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': src_s, 'toolCall': {'name': 'read_file', 'args': {'Path': p}}}, config=gcfg)\n"
                "def call_cmd(cmd, cwd=src_s):\n"
                "    return guard.evaluate_pretool_hook({'hookEventName': 'PreToolUse', 'cwd': cwd, 'toolCall': {'name': 'run_command', 'args': {'CommandLine': cmd}}}, config=gcfg)\n"
                "res = {\n"
                "    'launch_cwd': os.getcwd(),\n"
                "    'read_in_sub': call_read(str(pathlib.Path(src_s) / 'engine.py')),\n"
                "    'read_root_readme': call_read(str(pathlib.Path(repo_s) / 'README.md')),\n"
                "    'read_sibling_docs': call_read(str(pathlib.Path(repo_s) / 'docs' / 'guide.md')),\n"
                "    'rg_in_sub': call_cmd('rg score engine.py'),\n"
                "    'rg_out_readme': call_cmd(f'rg Sample {repo_s}/README.md'),\n"
                "    'rg_out_docs': call_cmd(f'rg Guide {repo_s}/docs'),\n"
                "    'git_show_in_sub': call_cmd('git show HEAD:src/engine.py'),\n"
                "    'git_show_head': call_cmd('git show HEAD'),\n"
                "    'git_show_mixed_rev': call_cmd('git show HEAD:src/engine.py HEAD'),\n"
                "    'git_show_mixed_dd': call_cmd('git show HEAD:src/engine.py -- src/engine.py'),\n"
                "    'git_show_blob_oid': call_cmd(f'git show {readme_blob}'),\n"
                "    'git_show_tree_oid': call_cmd(f'git show {root_tree}'),\n"
                "    'git_show_out_readme': call_cmd('git show HEAD:README.md'),\n"
                "    'git_show_root_tree': call_cmd('git show HEAD:'),\n"
                "    'git_diff_in_sub': call_cmd('git diff -- src/engine.py'),\n"
                "    'git_diff_out_dd': call_cmd('git diff -- README.md'),\n"
                "    'git_diff_out_pos': call_cmd('git diff README.md'),\n"
                "    'git_diff_bare': call_cmd('git diff'),\n"
                "    'git_cat_file_sub': call_cmd('git cat-file -p HEAD:src/engine.py'),\n"
                "    'git_cat_file_out': call_cmd('git cat-file -p HEAD:README.md'),\n"
                "    'git_ls_tree_full': call_cmd(f'git -C {src_s} ls-tree --full-tree -r HEAD'),\n"
                "    'git_ls_tree_full_root': call_cmd('git ls-tree --full-tree -r HEAD'),\n"
                "    'git_ls_tree_docs_oid': call_cmd(f'git ls-tree -r {docs_tree}'),\n"
                "    'git_c_docs': call_cmd(f'git -C {repo_s}/docs status'),\n"
                "    'git_c_nonexistent_out': call_cmd(f'git -C {repo_s}/no_such_dir status'),\n"
                "}\n"
                f"pathlib.Path({str(probe_sub)!r}).write_text(json.dumps(res))\n"
            ),
        )
        dummy_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dummy_s.bind(("127.0.0.1", 0))
        unused_p = int(dummy_s.getsockname()[1])
        dummy_s.close()
        sub_scfg = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_bin=stub_sub,
            agy_hooks_path=self.valid_hooks_path,
            expected_rw_bin=self.stub_rw_bin,
            expected_exe_realpath=os.path.realpath(sys.executable),
            upstream_model_proxy=("127.0.0.1", unused_p),
        )
        rc_sub, _ = session_cli.launch_admitted_task(
            task_id="task-crs-subpath",
            session_config=sub_scfg,
            gov_config=self.gov_cfg,
        )
        self.assertEqual(rc_sub, 0)
        obs = json.loads(probe_sub.read_text(encoding="utf-8"))
        self.assertEqual(obs["launch_cwd"], src_s)

        for allow_key in ("read_in_sub", "rg_in_sub", "git_show_in_sub", "git_show_head", "git_diff_in_sub", "git_diff_bare"):
            self.assertEqual(obs[allow_key]["decision"], "allow", f"{allow_key}: {obs[allow_key]}")
        self.assertIn("-- src", obs["git_diff_bare"]["overwrite"]["CommandLine"])

        # Live execution verification of rewritten git show/ls-tree commands against real git:
        # 1) `git show HEAD` MUST show ONLY `src/engine.py` (never `docs/guide.md`).
        p_show_head = subprocess.run(
            obs["git_show_head"]["overwrite"]["CommandLine"],
            shell=True,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_show_head.returncode, 0, p_show_head.stderr)
        self.assertIn("engine.py", p_show_head.stdout)
        self.assertNotIn("guide.md", p_show_head.stdout)
        self.assertNotIn("Restricted sibling doc", p_show_head.stdout)

        # 2) `git show <blob-oid>`, `git show <tree-oid>`, and `git ls-tree -r <docs-tree-oid>` are rewritten with
        #    `^{commit}`, so git hard-fails (rc=128) and leaks ZERO outside blob/tree content!
        for pinned_key in ("git_show_blob_oid", "git_show_tree_oid", "git_ls_tree_docs_oid"):
            dec_p = obs[pinned_key]
            if dec_p["decision"] == "allow":
                rewritten_cmd = dec_p["overwrite"]["CommandLine"]
                self.assertIn("^{commit}", rewritten_cmd)
                p_live = subprocess.run(rewritten_cmd, shell=True, capture_output=True, text=True, check=False)
                self.assertNotEqual(p_live.returncode, 0, f"{pinned_key} unexpectedly succeeded: {p_live.stdout}")
                self.assertNotIn("Sample Repo", p_live.stdout)
                self.assertNotIn("Restricted sibling doc", p_live.stdout)

        for deny_key in (
            "read_root_readme",
            "read_sibling_docs",
            "rg_out_readme",
            "rg_out_docs",
            "git_show_mixed_rev",
            "git_show_mixed_dd",
            "git_show_out_readme",
            "git_show_root_tree",
            "git_diff_out_dd",
            "git_diff_out_pos",
            "git_cat_file_sub",
            "git_cat_file_out",
            "git_ls_tree_full",
            "git_ls_tree_full_root",
            "git_c_docs",
            "git_c_nonexistent_out",
        ):
            self.assertEqual(obs[deny_key]["decision"], "deny", f"{deny_key}: {obs[deny_key]}")
            self.assertNotIn("SESSION_AUTH_INVALID", obs[deny_key].get("reason", ""))
        self.assertIn("outside authorized repo_subpath", obs["git_c_nonexistent_out"].get("reason", ""))

        # MEDIUM-21: attaching to existing workspace_id with mismatched git-export fails WORKSPACE_GRANT_MISMATCH.
        ad_rw1 = ad.admit_task(
            self.gov_cfg,
            task_id="task-rw-export-src",
            client_id="agy",
            mode="research-workspace",
            repo_path=self.repo,
            repo_ref=head_oid,
            repo_subpath="src",
        )
        wid_src = ad_rw1["task"]["research_workspace_scope"]["workspace_id"]

        # Exact match succeeds!
        ad_rw_ok = ad.admit_task(
            self.gov_cfg,
            task_id="task-rw-export-match",
            client_id="agy",
            mode="research-workspace",
            workspace_id=wid_src,
            repo_path=self.repo,
            repo_ref=head_oid,
            repo_subpath="src",
        )
        self.assertTrue(ad_rw_ok["ok"])

        # Mismatched subpath, mismatched commit ref, or wider whole-repo scope MUST fail WORKSPACE_GRANT_MISMATCH!
        for tid_bad, bad_ref, bad_sub in (
            ("task-rw-bad-sub", head_oid, "docs"),
            ("task-rw-bad-ref", first_oid, "src"),
            ("task-rw-bad-whole", head_oid, ""),
        ):
            with self.subTest(tid=tid_bad), self.assertRaises(ad.GovernanceError) as ctx_mm:
                ad.admit_task(
                    self.gov_cfg,
                    task_id=tid_bad,
                    client_id="agy",
                    mode="research-workspace",
                    workspace_id=wid_src,
                    repo_path=self.repo,
                    repo_ref=bad_ref,
                    repo_subpath=bad_sub,
                )
            self.assertEqual(ctx_mm.exception.code, "WORKSPACE_GRANT_MISMATCH")

    def test_rclone_copy_uses_non_duplicating_timeout_and_retry_flags(self) -> None:
        captured_copy_args: list[list[str]] = []
        base_runner = self.storage.rclone_runner

        def _recording_runner(args: list[str]) -> tuple[int, str, str]:
            if args and args[0] == "copy":
                captured_copy_args.append(list(args))
            return base_runner(args)

        rec_storage = rw.StorageConfig(
            state_root=self.state_root,
            data_root=self.data_root,
            wc_runner=self.fake_wc,
            rclone_runner=_recording_runner,
            skip_governed_wc_check_for_test=True,
        )
        rec_gov_cfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox_root,
            storage=rec_storage,
            wc_describe_runner=self._fake_wc_describe,
            wc_status_runner=self.gov_cfg.wc_status_runner,
            agy_preflight_runner=self.gov_cfg.agy_preflight_runner,
        )

        # 1. Verify research_workspace.deliver_from_workspace rclone copy flags.
        ad.register_drive_grant(
            rec_gov_cfg,
            grant_id="grant-rclone-flags",
            prefix="gdrive:research-out",
            folder_id="folder_id_valid_001",
        )
        admitted = ad.admit_task(
            rec_gov_cfg,
            task_id="task-rclone-flags",
            client_id="agy",
            needs_compute=True,
            needs_repo_read=True,
            repo_path=self.repo,
            delivery_required=True,
            drive_grant_id="grant-rclone-flags",
            destination="gdrive:research-out/sub-flags",
        )
        wid = admitted["task"]["research_workspace_scope"]["workspace_id"]
        ws_dir = Path(admitted["task"]["research_workspace_scope"]["work_dir"])
        (ws_dir / "payload.md").write_text("# Flags Test\n", encoding="utf-8")

        ws_res = rw.deliver_from_workspace(
            rec_storage,
            wid,
            source="payload.md",
            destination="gdrive:research-out/sub-flags",
            dry_run=False,
        )
        self.assertEqual(ws_res["receipt"]["status"], "VERIFIED_DELIVERED")

        # 2. Verify artifact_delivery.execute_delivery rclone copy flags.
        legacy_dir = self.root / "rclone-flags-legacy"
        legacy_dir.mkdir()
        lf = legacy_dir / "legacy_flags.md"
        lf_bytes = b"# Artifact Delivery Flags Test\n"
        lf.write_bytes(lf_bytes)
        adopted = ad.adopt_legacy_artifact(
            rec_gov_cfg,
            source_file=lf,
            expected_bytes=len(lf_bytes),
            expected_sha256=hashlib.sha256(lf_bytes).hexdigest(),
            origin_task_id="task-flags-ad",
            origin_session_id="sess-flags-ad",
            drive_grant_id="grant-rclone-flags",
            destination="gdrive:research-out/ad-flags",
            delivery_id="dlv-rclone-flags-ad",
        )
        self.assertEqual(adopted["delivery"]["status"], "ADOPTED_READY")
        ad_res = ad.execute_delivery(rec_gov_cfg, delivery_id="dlv-rclone-flags-ad", dry_run=False)
        self.assertEqual(ad_res["status"], "VERIFIED_DELIVERED")

        self.assertEqual(len(captured_copy_args), 2)
        expected_pairs = (
            ("--timeout", "120s"),
            ("--contimeout", "30s"),
            ("--retries", "1"),
            ("--low-level-retries", "1"),
            ("--transfers", "2"),
            ("--drive-upload-cutoff", "256k"),
            ("--drive-chunk-size", "1M"),
        )
        for argv in captured_copy_args:
            for flag, val in expected_pairs:
                self.assertIn(flag, argv, f"missing {flag} in {argv}")
                idx = argv.index(flag)
                self.assertEqual(argv[idx + 1], val, f"unexpected {flag} value in {argv}")

    def test_coordination_readiness_separates_dev_admission_topology_and_live_probe(self) -> None:
        linked_wt = self.root / "linked-wt-coord"
        linked_wt.mkdir()
        fake_ws = self.root / "fake-ws"
        fake_ws.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(fake_ws, 0o755)
        fake_nexus = self.root / "fake-qp-nexus"
        fake_nexus.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(fake_nexus, 0o755)
        safe_agy_wt = self.root / "safe-agy-worktree"
        safe_agy_wt.write_text(
            "#!/usr/bin/env bash\n# CONTROLLER_WRITER_MODE host-check guard\nextra=(--sandbox)\n",
            encoding="utf-8",
        )
        os.chmod(safe_agy_wt, 0o755)
        buggy_agy_wt = self.root / "buggy-agy-worktree"
        buggy_agy_wt.write_text(
            "#!/usr/bin/env bash\nextra=(--sandbox)\nexec agy \"${extra[@]}\" \"$@\"\n",
            encoding="utf-8",
        )
        os.chmod(buggy_agy_wt, 0o755)

        def _cfg(desc: dict, agy_wt: Path = safe_agy_wt) -> ad.GovernanceConfig:
            return ad.GovernanceConfig(
                governance_root=self.gov_root,
                outbox_root=self.outbox_root,
                storage=self.storage,
                wc_describe_runner=lambda _p: desc,
                worktree_session_bin=fake_ws,
                agy_worktree_bin=agy_wt,
                qp_nexus_bin=fake_nexus,
            )

        # 1. Healthy ACTIVE linked worktree -> dev ready + topology ready + provider proof honestly deferred to live session.
        ok_desc = {
            "code": "WRITER_SESSION_DESCRIBED",
            "role": "feature",
            "lifecycle": "ACTIVE",
            "allocation_id": "alloc-coord-1",
            "owner": "agy-coord",
            "repository_path": str(self.repo),
            "worktree_path": str(linked_wt),
            "lease": None,
        }
        r_ok = ad.evaluate_readiness(
            _cfg(ok_desc),
            client_id="agy",
            mode="managed-worktree",
            worktree_path=linked_wt,
            require_coordination_ready=True,
        )
        self.assertTrue(r_ok["ok"])
        self.assertEqual(r_ok["development_admission_readiness"], "READY")
        coord = r_ok["coordination_readiness"]
        self.assertTrue(coord["managed_topology_ready"])
        self.assertEqual(coord["provider_identity_verification"], "REQUIRES_LIVE_HOSTED_SESSION")
        self.assertEqual(coord["nexus_write_readiness"], "READY_FOR_LIVE_PROBE")
        self.assertEqual(coord["checkout_lifecycle"], "ACTIVE")

        # 2. Unconditional --sandbox agy-worktree -> dev ready, coordination BLOCKED (AGY_WORKTREE_SANDBOX_CONFLICT).
        r_bug = ad.evaluate_readiness(
            _cfg(ok_desc, agy_wt=buggy_agy_wt),
            client_id="agy",
            mode="managed-worktree",
            worktree_path=linked_wt,
            require_coordination_ready=True,
        )
        self.assertFalse(r_bug["ok"])
        self.assertEqual(r_bug["development_admission_readiness"], "READY")
        self.assertEqual(r_bug["coordination_readiness"]["nexus_write_readiness"], "BLOCKED")
        self.assertEqual(r_bug["coordination_blockers"][0]["code"], "AGY_WORKTREE_SANDBOX_CONFLICT")

        # 3. HANDOFF_READY lifecycle -> coordination BLOCKED (CHECKOUT_LIFECYCLE_NOT_ACTIVE).
        ho_desc = {**ok_desc, "lifecycle": "HANDOFF_READY"}
        r_ho = ad.evaluate_readiness(
            _cfg(ho_desc),
            client_id="agy",
            mode="managed-worktree",
            worktree_path=linked_wt,
            require_coordination_ready=True,
        )
        self.assertFalse(r_ho["ok"])
        self.assertEqual(r_ho["coordination_blockers"][0]["code"], "CHECKOUT_LIFECYCLE_NOT_ACTIVE")

        # 4. Live lease holder (current process identity!) -> WRITER_LEASE_HELD_BY_LIVE_HOLDER.
        cur_ident = rw.current_process_identity()
        live_desc = {
            **ok_desc,
            "lease": {
                "lease_id": "lease-live-1",
                "holder": {**cur_ident, "client_id": "agy", "session_id": "s-live", "run_id": "r-live"},
            },
        }
        r_live = ad.evaluate_readiness(
            _cfg(live_desc),
            client_id="agy",
            mode="managed-worktree",
            worktree_path=linked_wt,
            require_coordination_ready=True,
        )
        self.assertFalse(r_live["ok"])
        self.assertEqual(r_live["coordination_blockers"][0]["code"], "WRITER_LEASE_HELD_BY_LIVE_HOLDER")

        # 5. canonical-readonly forbids coordination writes without weakening dev read-only admission.
        r_can = ad.evaluate_readiness(
            ad.GovernanceConfig(
                governance_root=self.gov_root,
                outbox_root=self.outbox_root,
                storage=self.storage,
                agy_preflight_runner=lambda: {"agy_version": "1.5.19"},
            ),
            client_id="agy",
            mode="canonical-readonly",
            repo_path=self.repo,
        )
        self.assertTrue(r_can["ok"])
        self.assertEqual(r_can["coordination_readiness"]["nexus_write_readiness"], "FORBIDDEN_BY_MODE")

        # 6. Client compatibility matrix preserves pending_acceptance on non-AGY research modes & qoder-cn forbidden.
        matrix = ad.client_compatibility_matrix()
        self.assertEqual(matrix["agy"]["nexus_coordination_write"], "supported_via_managed_worktree")
        for non_agy in ("codex", "claude", "grok"):
            self.assertEqual(matrix[non_agy]["nexus_coordination_write"], "supported_via_managed_worktree")
            self.assertEqual(matrix[non_agy]["research_workspace_launch"], "pending_acceptance")
        self.assertEqual(matrix["qoder-cn"]["nexus_coordination_write"], "forbidden")

    def test_controlled_session_continuation_preserves_checkpoints_and_respects_lifecycle(self) -> None:
        linked_wt = self.root / "linked-wt-continue"
        linked_wt.mkdir()
        ckpt = self.root / "checkpoint-stage3.json"
        ckpt.write_text('{"step": 3}\n', encoding="utf-8")
        fake_ws = self.root / "fake-ws-c"
        fake_ws.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(fake_ws, 0o755)
        fake_nexus = self.root / "fake-nexus-c"
        fake_nexus.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(fake_nexus, 0o755)
        safe_agy_wt = self.root / "safe-agy-c"
        safe_agy_wt.write_text("#!/usr/bin/env bash\n# CONTROLLER_WRITER_MODE\n", encoding="utf-8")
        os.chmod(safe_agy_wt, 0o755)

        state = {"lifecycle": "RETAINED", "record_version": 7, "lease": None}
        resume_calls: list[tuple[Path, Path, int, str]] = []

        def _describe(_p: Path) -> dict:
            return {
                "code": "WRITER_SESSION_DESCRIBED",
                "role": "feature",
                "lifecycle": state["lifecycle"],
                "allocation_id": "alloc-cont-1",
                "owner": "agy:orig-owner",
                "repository_path": str(self.repo),
                "worktree_path": str(linked_wt),
                "lease": state["lease"],
            }

        def _status(_repo: Path) -> dict:
            return {
                "worktrees": [
                    {"path": str(linked_wt.resolve()), "record_version": state["record_version"]}
                ]
            }

        def _resume(repo: Path, wt: Path, rv: int, owner: str) -> dict:
            resume_calls.append((repo, wt, rv, owner))
            state["lifecycle"] = "ACTIVE"
            state["record_version"] = rv + 1
            return {"decision": {"code": "RESUMED"}}

        cfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox_root,
            storage=self.storage,
            wc_describe_runner=_describe,
            wc_status_runner=_status,
            wc_resume_runner=_resume,
            worktree_session_bin=fake_ws,
            agy_worktree_bin=safe_agy_wt,
            qp_nexus_bin=fake_nexus,
        )

        # 1. RETAINED without --resume-retained -> fails closed.
        with self.assertRaises(ad.GovernanceError) as ctx_ret:
            ad.continue_task(
                cfg,
                from_conversation_id="b9e4aa2b-31e9-4315-a3f8-c24e5a8ed233",
                to_mode="managed-worktree",
                worktree_path=linked_wt,
            )
        self.assertEqual(ctx_ret.exception.code, "CHECKOUT_LIFECYCLE_NOT_ACTIVE")

        # 2. RETAINED with wrong owner -> OWNER_MISMATCH (no resume called!).
        with self.assertRaises(ad.GovernanceError) as ctx_own:
            ad.continue_task(
                cfg,
                from_conversation_id="b9e4aa2b-31e9-4315-a3f8-c24e5a8ed233",
                to_mode="managed-worktree",
                worktree_path=linked_wt,
                resume_retained=True,
                resume_owner="impostor-owner",
            )
        self.assertEqual(ctx_own.exception.code, "OWNER_MISMATCH")
        self.assertEqual(resume_calls, [])

        # 3. RETAINED with exact owner + CAS -> resumes lawfully and binds 0600 continuation brief!
        res = ad.continue_task(
            cfg,
            from_conversation_id="b9e4aa2b-31e9-4315-a3f8-c24e5a8ed233",
            new_task_id="cont-task-1",
            to_mode="managed-worktree",
            worktree_path=linked_wt,
            checkpoint_paths=[str(ckpt)],
            governance_matter_id="smallcap-p2-governance-agy-coord-20261128-01",
            summary="Continue Stage 3 coordination cleanly",
            resume_retained=True,
            resume_owner="agy:orig-owner",
            require_coordination_ready=True,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(len(resume_calls), 1)
        self.assertEqual(resume_calls[0][2], 7)
        self.assertEqual(res["lease_recovery_status"], "RESUMED_FROM_RETAINED_CAS_V7")
        cont_ctx = res["task"]["recovery"]["continuation_context"]
        brief_path = Path(cont_ctx["brief_path"])
        self.assertTrue(brief_path.is_file())
        self.assertEqual(os.stat(brief_path).st_mode & 0o777, 0o600)
        self.assertEqual(cont_ctx["governance_matter_id"], "smallcap-p2-governance-agy-coord-20261128-01")
        self.assertEqual(cont_ctx["checkpoint_paths"], [str(ckpt.resolve())])

        # Launch passes AGENT_SESSION_CONTINUATION_BRIEF and fresh --run-id!
        captured: list[tuple[list[str], Path, dict[str, str]]] = []
        scfg = session_cli.SessionLaunchConfig(
            storage=self.storage,
            agy_worktree_bin=safe_agy_wt,
            worktree_session_bin=fake_ws,
            wc_describe_runner=_describe,
            delegated_runner=lambda argv, cwd, env: captured.append((argv, cwd, env)) or 0,
        )
        rc, _dlv = session_cli.launch_admitted_task(task_id="cont-task-1", session_config=scfg, gov_config=cfg)
        self.assertEqual(rc, 0)
        self.assertEqual(captured[-1][2].get("AGENT_SESSION_CONTINUATION_BRIEF"), str(brief_path))
        self.assertIn("--run-id", captured[-1][0])

        # 4. Live lease holder refuses preemption (WRITER_LEASE_HELD).
        cur_ident = rw.current_process_identity()
        state["lease"] = {
            "lease_id": "lease-live-c",
            "holder": {**cur_ident, "client_id": "agy", "session_id": "s-c", "run_id": "r-c"},
        }
        with self.assertRaises(ad.GovernanceError) as ctx_held:
            ad.continue_task(
                cfg,
                from_session_id="legacy-s2",
                to_mode="managed-worktree",
                worktree_path=linked_wt,
            )
        self.assertEqual(ctx_held.exception.code, "WRITER_LEASE_HELD")

        # 5. Sensitive/Holdout checkpoint path refused.
        state["lease"] = None
        with self.assertRaises(ad.GovernanceError) as ctx_sec:
            ad.continue_task(
                cfg,
                from_session_id="legacy-s3",
                to_mode="managed-worktree",
                worktree_path=linked_wt,
                checkpoint_paths=[str(self.root / "sealed_holdout" / "secret.json")],
            )
        self.assertEqual(ctx_sec.exception.code, "CHECKPOINT_PATH_FORBIDDEN")


if __name__ == "__main__":
    unittest.main()
