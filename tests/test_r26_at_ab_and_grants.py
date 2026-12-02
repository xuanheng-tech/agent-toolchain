from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from agent_toolchain import agent_session as asess  # noqa: E402
from agent_toolchain import artifact_delivery as ad  # noqa: E402
from agent_toolchain import research_jobs as rj  # noqa: E402
from agent_toolchain import research_workspace as rw  # noqa: E402
from tests.test_report24_remediation import FakeDriveRclone  # noqa: E402

# These tests run the delivery/admission flows in-process; the host-terminal kernel facts
# (user namespace, agent ancestry) describe the test runner, not the flows under test.
_HOST_TERMINAL = mock.patch(
    "agent_toolchain.artifact_delivery.host_terminal_violation", return_value=None
)


def setUpModule() -> None:
    _HOST_TERMINAL.start()


def tearDownModule() -> None:
    _HOST_TERMINAL.stop()


class TestR26AtABAndGrants(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.gov_root = self.root / "gov"
        self.state_root = self.root / "state"
        self.outbox_root = self.root / "outbox"
        self.src_root_a = self.root / "biz-a"
        self.src_root_b = self.root / "biz-b"
        for d in (self.gov_root, self.state_root, self.outbox_root, self.src_root_a, self.src_root_b):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        self.rclone_runner = FakeDriveRclone(
            {
                "gdrive:Reports/Unit": "folder-unit-001",
                "gdrive:Reports/OneShot": "folder-oneshot-001",
                "gdrive:Reports/BizA": "folder-biza-001",
            }
        )
        self.storage = rw.StorageConfig(
            state_root=self.state_root,
            governance_root=self.gov_root,
            rclone_runner=self.rclone_runner,
            skip_governed_wc_check_for_test=True,
        )
        self.config = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox_root,
            controlled_source_roots=(self.outbox_root, self.src_root_a, self.src_root_b),
            storage=self.storage,
            wc_describe_runner=lambda _p: {"code": "OUTSIDE_CONTROLLER_GOVERNANCE"},
            rclone_available_check=lambda: (True, "rclone v1.68.0"),
            rclone_bytes_runner=self.rclone_runner,
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    # ------------------------------------------------------------------
    # AT-A: bare_client_session cross-CLI stable verified Provider principal
    # ------------------------------------------------------------------

    def test_at_a_provider_classification_and_generic_shell_rejection(self) -> None:
        boot = "boot-test-1"
        generic_lineage = [
            {"pid": 500, "boot_id": boot, "start_ticks": 50, "state": "S", "exe_realpath": "/usr/bin/python3.12", "cmdline": ("python3", "agent-session")},
            {"pid": 400, "boot_id": boot, "start_ticks": 40, "state": "S", "exe_realpath": "/usr/bin/bash", "cmdline": ("bash",)},
            {"pid": 300, "boot_id": boot, "start_ticks": 30, "state": "S", "exe_realpath": "/usr/bin/tmux", "cmdline": ("tmux",)},
            {"pid": 200, "boot_id": boot, "start_ticks": 20, "state": "S", "exe_realpath": "/usr/sbin/sshd", "cmdline": ("sshd",)},
            {"pid": 1, "boot_id": boot, "start_ticks": 1, "state": "S", "exe_realpath": "/usr/lib/systemd/systemd", "cmdline": ("systemd",)},
        ]
        self.assertIsNone(ad._detect_provider_ancestor_from_lineage(generic_lineage))

        # Claude versioned binary path
        claude_lineage = [
            {"pid": 501, "boot_id": boot, "start_ticks": 51, "state": "S", "exe_realpath": "/usr/bin/bash", "cmdline": ("bash",)},
            {"pid": 120, "boot_id": boot, "start_ticks": 12, "state": "S", "exe_realpath": "/opt/local/share/claude/versions/2.1.332", "cmdline": ("claude",)},
        ]
        c_prov = ad._detect_provider_ancestor_from_lineage(claude_lineage)
        self.assertIsNotNone(c_prov)
        assert c_prov is not None
        self.assertEqual(c_prov["provider"], "claude")
        self.assertEqual(c_prov["pid"], 120)

        # Codex node entrypoint
        codex_lineage = [
            {"pid": 502, "boot_id": boot, "start_ticks": 52, "state": "S", "exe_realpath": "/usr/bin/node", "cmdline": ("node", "/usr/local/lib/node_modules/@openai/codex/bin/codex.js")},
        ]
        x_prov = ad._detect_provider_ancestor_from_lineage(codex_lineage)
        self.assertIsNotNone(x_prov)
        assert x_prov is not None
        self.assertEqual(x_prov["provider"], "codex")

        # Grok versioned binary
        grok_lineage = [
            {"pid": 503, "boot_id": boot, "start_ticks": 53, "state": "S", "exe_realpath": "/opt/grok/downloads/grok-1.0.92-linux-x86_64", "cmdline": ("grok",)},
        ]
        g_prov = ad._detect_provider_ancestor_from_lineage(grok_lineage)
        self.assertIsNotNone(g_prov)
        assert g_prov is not None
        self.assertEqual(g_prov["provider"], "grok")

        # Forbidden client raises CLIENT_FORBIDDEN
        forbidden_lineage = [
            {"pid": 504, "boot_id": boot, "start_ticks": 54, "state": "S", "exe_realpath": "/usr/local/bin/qoder-cn", "cmdline": ("qoder-cn",)},
        ]
        with self.assertRaises(ad.GovernanceError) as ctx:
            ad._detect_provider_ancestor_from_lineage(forbidden_lineage)
        self.assertEqual(ctx.exception.code, "CLIENT_FORBIDDEN")

    def test_at_a_bare_agent_cross_cli_lifecycle_and_other_agent_denied(self) -> None:
        ad.register_drive_grant(
            self.config,
            grant_id="unit-bare-grant",
            prefix="gdrive:Reports/Unit",
            folder_id="folder-unit-001",
            allowed_modes=["canonical-readonly"],
        )
        sample = self.outbox_root / "bare-report.md"
        sample.write_text("# Bare Agent Report\n", encoding="utf-8")
        boot = "boot-ata-1"

        def _lineage_for(cli_pid: int, cli_ticks: int, agent_pid: int, agent_ticks: int) -> list[dict[str, object]]:
            return [
                {"pid": cli_pid, "boot_id": boot, "start_ticks": cli_ticks, "state": "R", "exe_realpath": "/usr/bin/python3", "cmdline": ("python3", "agent-session")},
                {"pid": cli_pid - 1, "boot_id": boot, "start_ticks": cli_ticks - 1, "state": "S", "exe_realpath": "/usr/bin/bash", "cmdline": ("bash", "-c", "agent-session")},
                {"pid": agent_pid, "boot_id": boot, "start_ticks": agent_ticks, "state": "S", "exe_realpath": "/usr/local/bin/agy", "cmdline": ("agy",)},
                {"pid": 1, "boot_id": boot, "start_ticks": 1, "state": "S", "exe_realpath": "/usr/lib/systemd/systemd", "cmdline": ("systemd",)},
            ]

        # CLI process 1 (pid=2001) under live Agent A (pid=100) creates delivery
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=_lineage_for(2001, 20010, 100, 1000)),
            mock.patch.object(rw, "current_process_identity", return_value={"pid": 2001, "boot_id": boot, "start_ticks": 20010}),
        ):
            req_res = ad.request_controlled_delivery(
                self.config,
                source=str(sample),
                drive_grant_id="unit-bare-grant",
                idempotency_key="bare-idem-001",
            )
        did = req_res["delivery_id"]
        self.assertEqual(req_res["delivery"]["caller_binding"]["provider_ancestor"]["pid"], 100)
        self.assertEqual(req_res["delivery"]["caller_binding"]["provider_ancestor"]["provider"], "agy")

        # CLI process 2 (pid=2002, process 1 exited) under SAME live Agent A (pid=100) -> status, list, recover SUCCEED
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=_lineage_for(2002, 20020, 100, 1000)),
            mock.patch.object(rw, "current_process_identity", return_value={"pid": 2002, "boot_id": boot, "start_ticks": 20020}),
        ):
            st_res = ad.status_delivery(self.config, did)
            self.assertEqual(st_res["delivery_id"], did)
            ls_res = ad.list_deliveries(self.config)
            self.assertEqual([d["delivery_id"] for d in ls_res["deliveries"]], [did])
            rec_res = ad.recover_delivery(self.config, did, execute=False)
            self.assertEqual(rec_res["delivery_id"], did)

        # CLI process 3 (pid=2003) under SAME live Agent A -> idempotent same-key retry SUCCEEDS
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=_lineage_for(2003, 20030, 100, 1000)),
            mock.patch.object(rw, "current_process_identity", return_value={"pid": 2003, "boot_id": boot, "start_ticks": 20030}),
        ):
            retry_res = ad.request_controlled_delivery(
                self.config,
                source=str(sample),
                drive_grant_id="unit-bare-grant",
                idempotency_key="bare-idem-001",
            )
            self.assertEqual(retry_res["delivery_id"], did)
            self.assertTrue(retry_res["idempotent_replay"])

        # DIFFERENT live Agent B (pid=500) -> DENIED for status, recover, same-key retry, and invisible in list
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=_lineage_for(3001, 30010, 500, 5000)),
            mock.patch.object(rw, "current_process_identity", return_value={"pid": 3001, "boot_id": boot, "start_ticks": 30010}),
        ):
            with self.assertRaises(ad.GovernanceError) as ctx_st:
                ad.status_delivery(self.config, did)
            self.assertEqual(ctx_st.exception.code, "CALLER_TASK_SCOPE_DENIED")

            with self.assertRaises(ad.GovernanceError) as ctx_rc:
                ad.recover_delivery(self.config, did, execute=False)
            self.assertEqual(ctx_rc.exception.code, "CALLER_TASK_SCOPE_DENIED")

            with self.assertRaises(ad.GovernanceError) as ctx_id:
                ad.request_controlled_delivery(
                    self.config,
                    source=str(sample),
                    drive_grant_id="unit-bare-grant",
                    idempotency_key="bare-idem-001",
                )
            self.assertEqual(ctx_id.exception.code, "CALLER_TASK_SCOPE_DENIED")

            ls_b = ad.list_deliveries(self.config)
            self.assertEqual(ls_b["deliveries"], [])

    def test_at_a_plain_shell_without_provider_never_shares_bash_or_systemd(self) -> None:
        ad.register_drive_grant(
            self.config,
            grant_id="unit-shell-grant",
            prefix="gdrive:Reports/Unit",
            folder_id="folder-unit-001",
            allowed_modes=["canonical-readonly"],
        )
        sample = self.outbox_root / "shell-report.md"
        sample.write_text("# Shell Report\n", encoding="utf-8")
        boot = "boot-shell-1"

        def _shell_lineage(cli_pid: int, cli_ticks: int) -> list[dict[str, object]]:
            return [
                {"pid": cli_pid, "boot_id": boot, "start_ticks": cli_ticks, "state": "R", "exe_realpath": "/usr/bin/python3", "cmdline": ("python3", "agent-session")},
                {"pid": 50, "boot_id": boot, "start_ticks": 500, "state": "S", "exe_realpath": "/usr/bin/bash", "cmdline": ("bash",)},
                {"pid": 1, "boot_id": boot, "start_ticks": 1, "state": "S", "exe_realpath": "/usr/lib/systemd/systemd", "cmdline": ("systemd",)},
            ]

        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=_shell_lineage(4001, 40010)),
            mock.patch.object(rw, "current_process_identity", return_value={"pid": 4001, "boot_id": boot, "start_ticks": 40010}),
        ):
            req_res = ad.request_controlled_delivery(
                self.config,
                source=str(sample),
                drive_grant_id="unit-shell-grant",
            )
        did = req_res["delivery_id"]
        self.assertIsNone(req_res["delivery"]["caller_binding"]["provider_ancestor"])

        # Second shell CLI under SAME bash (pid=50) and systemd (pid=1) MUST BE DENIED
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=_shell_lineage(4002, 40020)),
            mock.patch.object(rw, "current_process_identity", return_value={"pid": 4002, "boot_id": boot, "start_ticks": 40020}),
        ):
            with self.assertRaises(ad.GovernanceError) as ctx:
                ad.status_delivery(self.config, did)
            self.assertEqual(ctx.exception.code, "CALLER_TASK_SCOPE_DENIED")

    def test_at_a_lawful_signed_continuation_grants_recovery_access(self) -> None:
        ad.register_drive_grant(
            self.config,
            grant_id="unit-cont-grant",
            prefix="gdrive:Reports/Unit",
            folder_id="folder-unit-001",
            allowed_modes=["canonical-readonly"],
        )
        sample = self.outbox_root / "cont-report.md"
        sample.write_text("# Continued Report\n", encoding="utf-8")
        boot = "boot-cont-1"
        old_prov = {"provider": "agy", "pid": 111, "boot_id": boot, "start_ticks": 1110, "exe_realpath": "/usr/local/bin/agy"}
        old_lineage = [
            {"pid": 2111, "boot_id": boot, "start_ticks": 21110, "state": "R", "exe_realpath": "/usr/bin/python3", "cmdline": ("python3",)},
            {"pid": 111, "boot_id": boot, "start_ticks": 1110, "state": "S", "exe_realpath": "/usr/local/bin/agy", "cmdline": ("agy",)},
        ]
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=old_lineage),
            mock.patch.object(rw, "current_process_identity", return_value={"pid": 2111, "boot_id": boot, "start_ticks": 21110}),
        ):
            req_res = ad.request_controlled_delivery(
                self.config,
                source=str(sample),
                drive_grant_id="unit-cont-grant",
            )
        did = req_res["delivery_id"]

        # Host-trusted task continue binds continued_from_delivery_ids + continued_from_provider_ancestor
        repo_dir = self.root / "repo-cont"
        repo_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo_dir)], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True)
        (repo_dir / "README.md").write_text("# Demo\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)
        from agent_toolchain import agent_session as ags

        with mock.patch.object(
            ags,
            "verify_agy_research_preflight",
            return_value={
                "ok": True,
                "agy_version": "1.5.20",
                "agy_realpath": "/usr/local/bin/agy",
                "hook_fingerprint": "unit-fp",
            },
        ):
            cont_res = ad.continue_task(
                self.config,
                from_session_id="bare-old-session",
                new_task_id="task-cont-001",
                to_mode="canonical-readonly",
                client_id="agy",
                repo_path=repo_dir,
                continued_from_delivery_ids=[did],
                continued_from_provider_ancestor=old_prov,
                summary="Lawful continuation of bare session delivery",
            )
        new_task = cont_res["task"]
        # Simulate new strict_crs session admitted for task-cont-001 under a NEW provider PID (pid=999)
        active_sess = {
            "session_id": new_task["session_id"],
            "session_mode": "canonical-readonly",
            "client_id": "agy",
            "task_id": "task-cont-001",
            "outbox_dir": new_task["write_scope"]["outbox_dir"],
        }
        new_lineage = [
            {"pid": 9001, "boot_id": boot, "start_ticks": 90010, "state": "R", "exe_realpath": "/usr/bin/python3", "cmdline": ("python3",)},
            {"pid": 999, "boot_id": boot, "start_ticks": 9990, "state": "S", "exe_realpath": "/usr/local/bin/agy", "cmdline": ("agy",)},
        ]
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=active_sess),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=new_lineage),
            mock.patch.object(rw, "current_process_identity", return_value={"pid": 9001, "boot_id": boot, "start_ticks": 90010}),
        ):
            st_res = ad.status_delivery(self.config, did)
            self.assertEqual(st_res["delivery_id"], did)

    # ------------------------------------------------------------------
    # AT-B: managed_worktree_agent explicit host-check denial fail-closed
    # ------------------------------------------------------------------

    def test_at_b_managed_worktree_explicit_denial_and_auth_failures_fail_closed(self) -> None:
        wt_dir = self.root / "wt-managed"
        wt_dir.mkdir()
        can_dir = self.root / "repo-canonical"
        can_dir.mkdir()
        boot = "boot-atb-1"
        agy_lineage = [
            {"pid": 6001, "boot_id": boot, "start_ticks": 60010, "state": "R", "exe_realpath": "/usr/bin/python3", "cmdline": ("python3",)},
            {"pid": 600, "boot_id": boot, "start_ticks": 6000, "state": "S", "exe_realpath": "/usr/local/bin/agy", "cmdline": ("agy",)},
        ]

        base_desc = {
            "code": "WRITER_SESSION_DESCRIBED",
            "role": "linked",
            "repository_path": str(can_dir),
            "worktree_path": str(wt_dir),
            "allocation_id": "alloc-001",
            "lifecycle": "ACTIVE",
            "task_key": "task-wt-1",
            "authority_key": "auth-wt-1",
            "owner": "owner-a",
            "lease": {
                "lease_id": "lease-001",
                "status": "ACTIVE",
                "holder": {"pid": 600, "boot_id": boot, "start_ticks": 6000, "client_id": "agy"},
            },
        }

        cases = [
            (
                "explicit host-check REFUSED",
                base_desc,
                {"decision": {"ok": False, "admission": "REFUSED", "code": "HOST_CHECK_DENIED"}, "_returncode": 1},
            ),
            (
                "expired lease",
                {**base_desc, "lease": {**base_desc["lease"], "status": "EXPIRED"}},
                None,
            ),
            (
                "wrong holder lineage",
                {
                    **base_desc,
                    "lease": {
                        "lease_id": "lease-001",
                        "status": "ACTIVE",
                        "holder": {"pid": 9999, "boot_id": boot, "start_ticks": 99990, "client_id": "agy"},
                    },
                },
                None,
            ),
            (
                "forbidden client_id",
                {
                    **base_desc,
                    "lease": {
                        "lease_id": "lease-001",
                        "status": "ACTIVE",
                        "holder": {"pid": 600, "boot_id": boot, "start_ticks": 6000, "client_id": "qoder-cn"},
                    },
                },
                None,
            ),
            (
                "missing allocation_id",
                {**base_desc, "allocation_id": ""},
                None,
            ),
            (
                "non-ACTIVE lifecycle",
                {**base_desc, "lifecycle": "HANDOFF_READY"},
                None,
            ),
            (
                "describe reports linked-worktree lease error",
                {
                    "code": "WRITER_LEASE_EXPIRED",
                    "role": "linked",
                    "repository_path": str(can_dir),
                    "worktree_path": str(wt_dir),
                    "allocation_id": "alloc-001",
                },
                None,
            ),
        ]

        for label, desc_payload, hc_payload in cases:
            with self.subTest(case=label):
                cfg = ad.GovernanceConfig(
                    governance_root=self.gov_root,
                    outbox_root=self.outbox_root,
                    storage=self.storage,
                    wc_describe_runner=lambda _p, d=desc_payload: d,
                    wc_host_check_runner=lambda _p, h=hc_payload: h,
                )
                with (
                    mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
                    mock.patch.object(rw, "collect_ancestor_lineage", return_value=agy_lineage),
                ):
                    with self.assertRaises(ad.GovernanceError) as ctx:
                        ad._resolve_delivery_principal(cfg, cwd=wt_dir)
                    self.assertEqual(ctx.exception.code, "UNTRUSTED_CALLER_CONTEXT")

        # Positive controls: canonical checkout and off-repo bare sessions still work!
        for label, desc_payload in (
            ("canonical checkout", {"code": "BLOCK_CANONICAL", "role": "canonical", "canonical_protected": True, "repository_path": str(can_dir), "worktree_path": str(can_dir)}),
            ("off-repo", {"code": "OUTSIDE_CONTROLLER_GOVERNANCE"}),
        ):
            with self.subTest(positive=label):
                cfg = ad.GovernanceConfig(
                    governance_root=self.gov_root,
                    outbox_root=self.outbox_root,
                    storage=self.storage,
                    wc_describe_runner=lambda _p, d=desc_payload: d,
                )
                with (
                    mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
                    mock.patch.object(rw, "collect_ancestor_lineage", return_value=agy_lineage),
                ):
                    principal, _ = ad._resolve_delivery_principal(cfg, cwd=can_dir)
                    self.assertEqual(principal["principal_type"], "bare_client_session")
                    self.assertEqual(principal["client_id"], "agy")

    # ------------------------------------------------------------------
    # Machine-Executable drive-grant/v1 Constraints & One-Shot Binding
    # ------------------------------------------------------------------

    def test_legacy_signed_grant_backward_compatibility(self) -> None:
        key = ad._ensure_gov_key(self.gov_root)
        legacy_body = {
            "remote": "gdrive:",
            "allowed_prefix": "Reports/Unit",
            "target_folder_id": "folder-unit-001",
            "max_file_bytes": 50 * 1024 * 1024,
            "max_total_bytes": 200 * 1024 * 1024,
            "require_secret_scan": True,
            "allowed_modes": ["canonical-readonly", "managed-worktree"],
        }
        legacy_record = {
            "schema_version": ad.GOVERNANCE_SCHEMA_VERSION,
            "contract": ad.DRIVE_GRANT_CONTRACT,
            "grant_id": "legacy-existing-grant",
            "owner_uid": os.getuid(),
            "status": "ACTIVE",
            "created_at": "2026-11-01T00:00:00Z",
            "updated_at": "2026-11-01T00:00:00Z",
            "created_by_pid": os.getpid(),
            "note": "pre-1.4.4 signed grant",
            "grant": legacy_body,
            "grant_sha256": rw.compute_grant_sha256(legacy_body),
        }
        legacy_record["grant_mac"] = ad._compute_record_mac(key, legacy_record, "grant_mac")
        gpath = ad._grant_path(self.gov_root, "legacy-existing-grant")
        gpath.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(gpath.parent, 0o700)
        rw._atomic_write_json(gpath, legacy_record)

        loaded = ad.load_and_verify_drive_grant(self.config, "legacy-existing-grant", require_active=True)
        self.assertEqual(loaded["grant_id"], "legacy-existing-grant")
        self.assertNotIn("allowed_clients", loaded["grant"])

    def test_grant_allowed_clients_source_roots_task_patterns_and_quota_scope(self) -> None:
        reg = ad.register_drive_grant(
            self.config,
            grant_id="scoped-biza-grant",
            prefix="gdrive:Reports/BizA",
            folder_id="folder-biza-001",
            allowed_modes=["canonical-readonly", "managed-worktree"],
            allowed_clients=["agy", "claude"],
            allowed_source_roots=[str(self.src_root_a)],
            allow_task_outbox=False,
            allowed_task_id_patterns=[r"^biza-.*$"],
        )
        self.assertEqual(reg["grant"]["grant"]["quota_scope"], "per_delivery")
        self.assertEqual(reg["grant"]["grant"]["allowed_clients"], ["agy", "claude"])

        file_a = self.src_root_a / "ok.md"
        file_a.write_text("# Biz A Report\n", encoding="utf-8")
        file_b = self.src_root_b / "cross.md"
        file_b.write_text("# Biz B Cross\n", encoding="utf-8")
        boot = "boot-grant-1"

        # 1. Wrong client (codex) -> CLIENT_NOT_ALLOWED_BY_GRANT
        codex_lineage = [
            {"pid": 7001, "boot_id": boot, "start_ticks": 70010, "state": "R", "exe_realpath": "/usr/bin/python3", "cmdline": ("python3",)},
            {"pid": 700, "boot_id": boot, "start_ticks": 7000, "state": "S", "exe_realpath": "/usr/bin/node", "cmdline": ("node", "/usr/local/lib/node_modules/@openai/codex/bin/codex.js")},
        ]
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=codex_lineage),
        ):
            with self.assertRaises(ad.GovernanceError) as ctx:
                ad.request_controlled_delivery(self.config, source=str(file_a), drive_grant_id="scoped-biza-grant")
            self.assertEqual(ctx.exception.code, "CLIENT_NOT_ALLOWED_BY_GRANT")

        # 2. Bare agy (no verified task) when allowed_task_id_patterns is set -> TASK_NOT_ALLOWED_BY_GRANT
        agy_lineage = [
            {"pid": 7002, "boot_id": boot, "start_ticks": 70020, "state": "R", "exe_realpath": "/usr/bin/python3", "cmdline": ("python3",)},
            {"pid": 701, "boot_id": boot, "start_ticks": 7010, "state": "S", "exe_realpath": "/usr/local/bin/agy", "cmdline": ("agy",)},
        ]
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=agy_lineage),
        ):
            with self.assertRaises(ad.GovernanceError) as ctx:
                ad.request_controlled_delivery(self.config, source=str(file_a), drive_grant_id="scoped-biza-grant")
            self.assertEqual(ctx.exception.code, "TASK_NOT_ALLOWED_BY_GRANT")

        # 3. Managed worktree with matching task_key + agy, cross-business source root -> DELIVER_SOURCE_OUTSIDE_GRANT_SCOPE
        wt_dir = self.root / "wt-biza"
        wt_dir.mkdir()
        can_dir = self.root / "can-biza"
        can_dir.mkdir()
        desc_ok = {
            "code": "WRITER_SESSION_DESCRIBED",
            "role": "linked",
            "repository_path": str(can_dir),
            "worktree_path": str(wt_dir),
            "allocation_id": "alloc-biza",
            "lifecycle": "ACTIVE",
            "task_key": "biza-20261130",
            "authority_key": "auth-biza",
            "owner": "owner-a",
            "lease": {"lease_id": "l-1", "status": "ACTIVE", "holder": {"pid": 701, "boot_id": boot, "start_ticks": 7010, "client_id": "agy"}},
        }
        cfg_wt = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox_root,
            controlled_source_roots=(self.outbox_root, self.src_root_a, self.src_root_b),
            storage=self.storage,
            wc_describe_runner=lambda _p: desc_ok,
            wc_host_check_runner=lambda _p: {"decision": {"ok": True, "holder": desc_ok["lease"]["holder"]}},
            rclone_available_check=lambda: (True, "rclone v1.68.0"),
            rclone_bytes_runner=self.rclone_runner,
        )
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=agy_lineage),
        ):
            with self.assertRaises(ad.GovernanceError) as ctx:
                ad.request_controlled_delivery(cfg_wt, source=str(file_b), drive_grant_id="scoped-biza-grant")
            self.assertEqual(ctx.exception.code, "DELIVER_SOURCE_OUTSIDE_GRANT_SCOPE")

            # Positive: biz-a file succeeds and records quota_scope="per_delivery"
            ok_res = ad.request_controlled_delivery(cfg_wt, source=str(file_a), drive_grant_id="scoped-biza-grant")
            self.assertEqual(ok_res["delivery"]["quota_scope"], "per_delivery")

        # 4. Managed worktree with WRONG task_key -> TASK_NOT_ALLOWED_BY_GRANT
        desc_wrong_task = {**desc_ok, "task_key": "other-biz-999"}
        cfg_wrong = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox_root,
            controlled_source_roots=(self.outbox_root, self.src_root_a, self.src_root_b),
            storage=self.storage,
            wc_describe_runner=lambda _p: desc_wrong_task,
            wc_host_check_runner=lambda _p: {"decision": {"ok": True, "holder": desc_ok["lease"]["holder"]}},
        )
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=None),
            mock.patch.object(rw, "collect_ancestor_lineage", return_value=agy_lineage),
        ):
            with self.assertRaises(ad.GovernanceError) as ctx:
                ad.request_controlled_delivery(cfg_wrong, source=str(file_a), drive_grant_id="scoped-biza-grant")
            self.assertEqual(ctx.exception.code, "TASK_NOT_ALLOWED_BY_GRANT")

    def test_pinned_single_use_file_binding_and_revocation_propagation(self) -> None:
        stranded = self.root / "stranded-dir" / "stranded-report.md"
        stranded.parent.mkdir(parents=True, exist_ok=True)
        payload = b"# Stranded Single-Use Report\n"
        stranded.write_bytes(payload)
        sha = hashlib.sha256(payload).hexdigest()

        other_file = stranded.parent / "other.md"
        other_file.write_bytes(payload)

        ad.register_drive_grant(
            self.config,
            grant_id="oneshot-takeover",
            prefix="gdrive:Reports/OneShot",
            folder_id="folder-oneshot-001",
            allowed_modes=["canonical-readonly"],
            pinned_source_file={
                "path": str(stranded),
                "sha256": sha,
                "size_bytes": len(payload),
                "single_use": True,
            },
        )

        # Wrong path (same content!) -> PINNED_SOURCE_MISMATCH
        with self.assertRaises(ad.GovernanceError) as ctx:
            ad.request_controlled_delivery(
                self.config,
                source=str(other_file),
                drive_grant_id="oneshot-takeover",
                host_admin=True,
            )
        self.assertIn(ctx.exception.code, {"PINNED_SOURCE_MISMATCH", "DELIVER_SOURCE_OUTSIDE_SCOPE"})

        # Exact file succeeds and delivers once
        res1 = ad.request_controlled_delivery(
            self.config,
            source=str(stranded),
            drive_grant_id="oneshot-takeover",
            execute=True,
            host_admin=True,
        )
        self.assertEqual(res1["status"], "VERIFIED_DELIVERED")

        # Second attempt with same single-use grant -> SINGLE_USE_GRANT_EXHAUSTED
        with self.assertRaises(ad.GovernanceError) as ctx2:
            ad.request_controlled_delivery(
                self.config,
                source=str(stranded),
                drive_grant_id="oneshot-takeover",
                host_admin=True,
            )
        self.assertEqual(ctx2.exception.code, "SINGLE_USE_GRANT_EXHAUSTED")

        # Revocation propagation: blocks new request, in-flight execute, recover --execute, and research-policy/v1
        ad.register_drive_grant(
            self.config,
            grant_id="revocable-grant",
            prefix="gdrive:Reports/Unit",
            folder_id="folder-unit-001",
            allowed_modes=["canonical-readonly", "research-workspace"],
            allowed_clients=["agy"],
        )
        # Register research-policy/v1 referencing revocable-grant
        jobs_state = self.root / "jobs-state"
        jobs_stage = self.root / "jobs-stage"
        jcfg = rj.JobStorageConfig(
            state_root=jobs_state,
            staging_root=jobs_stage,
            ws_config=self.storage,
            governance_root=self.gov_root,
        )
        policy_raw = {
            "policy_id": "pol-revocable",
            "allowed_clients": ["agy"],
            "allowed_dataset_roots": [str(self.src_root_a)],
            "drive_grant_ref": {
                "grant_id": "revocable-grant",
                "governance_root": str(self.gov_root),
                "allowed_subdir_pattern": r"^[a-z0-9_-]+$",
            },
        }
        pol_res = rj.register_policy(jcfg, policy_raw)
        self.assertTrue(pol_res["ok"])

        # Policy with allowed_clients=['agy'] fails against a grant restricted to ['claude']
        ad.register_drive_grant(
            self.config,
            grant_id="claude-only-grant",
            prefix="gdrive:Reports/Unit",
            folder_id="folder-unit-001",
            allowed_modes=["research-workspace"],
            allowed_clients=["claude"],
        )
        bad_pol = {
            **policy_raw,
            "policy_id": "pol-bad-client",
            "allowed_clients": ["agy"],
            "drive_grant_ref": {
                **policy_raw["drive_grant_ref"],
                "grant_id": "claude-only-grant",
            },
        }
        with self.assertRaises(rj.JobError) as ctx_p:
            rj.register_policy(jcfg, bad_pol)
        self.assertEqual(ctx_p.exception.code, "CLIENT_NOT_ALLOWED_BY_GRANT")

        # Create in-flight delivery BEFORE revoking
        f_rev = self.outbox_root / "before-revoke.md"
        f_rev.write_text("# Pending\n", encoding="utf-8")
        req_rev = ad.request_controlled_delivery(
            self.config, source=str(f_rev), drive_grant_id="revocable-grant", host_admin=True
        )
        did_rev = req_rev["delivery_id"]

        # Revoke the grant!
        ad.revoke_drive_grant(self.config, "revocable-grant", reason="unit revocation test")

        # New request blocked
        with self.assertRaises(ad.GovernanceError) as ctx_r1:
            ad.request_controlled_delivery(
                self.config, source=str(f_rev), drive_grant_id="revocable-grant", host_admin=True
            )
        self.assertEqual(ctx_r1.exception.code, "DRIVE_GRANT_REVOKED")

        # In-flight execute blocked
        with self.assertRaises(ad.GovernanceError) as ctx_r2:
            ad.execute_delivery(self.config, delivery_id=did_rev)
        self.assertEqual(ctx_r2.exception.code, "DRIVE_GRANT_REVOKED")

        # Recover --execute blocked
        with self.assertRaises(ad.GovernanceError) as ctx_r3:
            ad.recover_delivery(self.config, did_rev, execute=True, host_admin=True)
        self.assertEqual(ctx_r3.exception.code, "DRIVE_GRANT_REVOKED")

        # Linked research-policy/v1 blocked
        loaded_pol, *_ = rj._load_and_verify_policy(jcfg, "pol-revocable")
        with self.assertRaises(rj.JobError) as ctx_r4:
            rj._resolve_policy_drive_grant_effective(jcfg, loaded_pol, require_active=True)
        self.assertEqual(ctx_r4.exception.code, "DRIVE_GRANT_REVOKED")

    def test_cli_grant_register_new_flags_parse(self) -> None:
        parser = asess.build_subcommand_parser()
        args = parser.parse_args(
            [
                "grant",
                "register",
                "--grant-id",
                "cli-grant-1",
                "--prefix",
                "gdrive:Reports/Unit",
                "--folder-id",
                "folder-unit-001",
                "--allowed-client",
                "agy",
                "--allowed-client",
                "claude",
                "--allowed-source-root",
                str(self.src_root_a),
                "--no-task-outbox",
                "--allowed-task-pattern",
                "^unit-.*$",
                "--pin-source-file",
                str(self.src_root_a / "a.md"),
                "--pin-source-sha256",
                "a" * 64,
                "--pin-source-size",
                "123",
                "--single-use",
            ]
        )
        self.assertEqual(args.allowed_client, ["agy", "claude"])
        self.assertEqual(args.allowed_source_root, [str(self.src_root_a)])
        self.assertFalse(args.allow_task_outbox)
        self.assertEqual(args.allowed_task_pattern, ["^unit-.*$"])
        self.assertEqual(args.pin_source_size, 123)
        self.assertTrue(args.single_use)

    # ------------------------------------------------------------------
    # Track 0: Continuation Brief Producer Completeness
    # ------------------------------------------------------------------

    def test_continue_task_integration_queue_fallback_and_brief_fields(self) -> None:
        can_dir = self.root / "repo-track0"
        ref_wt = self.root / "wt-frozen"
        act_wt = self.root / "wt-active"
        for d in (can_dir, ref_wt, act_wt):
            d.mkdir(parents=True, exist_ok=True)

        def _wc_desc(p: Path) -> dict[str, object]:
            if p.resolve() == ref_wt.resolve():
                return {
                    "code": "WRITER_SESSION_DESCRIBED",
                    "role": "linked",
                    "repository_path": str(can_dir),
                    "worktree_path": str(ref_wt),
                    "allocation_id": "alloc-frozen-42",
                    "lifecycle": "HANDOFF_READY",
                    "owner": "owner-frozen",
                    "task_key": "task-frozen-42",
                    "authority_key": "auth-frozen-42",
                    "head_oid": "deadbeef" * 5,
                }
            return {
                "code": "WRITER_SESSION_DESCRIBED",
                "role": "linked",
                "repository_path": str(can_dir),
                "worktree_path": str(act_wt),
                "allocation_id": "alloc-active-99",
                "lifecycle": "ACTIVE",
                "owner": "owner-active",
                "task_key": "task-active-99",
                "authority_key": "auth-active-99",
            }

        # status --json intentionally omits integration_intent on the worktree row!
        def _wc_status(_repo: Path) -> dict[str, object]:
            return {
                "worktrees": [
                    {
                        "path": str(ref_wt.resolve()),
                        "head_oid": "deadbeef" * 5,
                    }
                ]
            }

        # integration-queue --all --json carries the queued intent!
        def _wc_iq(_repo: Path) -> dict[str, object]:
            return {
                "intents": [
                    {
                        "intent_id": "intent-007",
                        "status": "QUEUED",
                        "authority_key": "auth-frozen-42",
                        "allocation_id": "alloc-frozen-42",
                        "worktree_path": str(ref_wt.resolve()),
                    }
                ]
            }

        cfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox_root,
            storage=self.storage,
            wc_describe_runner=_wc_desc,
            wc_status_runner=_wc_status,
            wc_integration_queue_runner=_wc_iq,
        )

        res = ad.continue_task(
            cfg,
            from_conversation_id="conv-old-123",
            new_task_id="task-track0-new",
            to_mode="managed-worktree",
            client_id="agy",
            worktree_path=act_wt,
            reference_handoff_worktree=ref_wt,
            governance_matter_id="matter-cp12-test",
            summary="Continue from frozen handoff",
        )
        ref_info = res["reference_handoff"]
        self.assertEqual(ref_info["frozen_commit"], "deadbeef" * 5)
        self.assertEqual(ref_info["allocation_id"], "alloc-frozen-42")
        self.assertIsNotNone(ref_info["integration_intent"])
        self.assertEqual(ref_info["integration_intent"]["intent_id"], "intent-007")
        self.assertEqual(ref_info["integration_intent"]["status"], "QUEUED")
        self.assertEqual(ref_info["integration_intent"]["authority_key"], "auth-frozen-42")

        brief_path = Path(res["task"]["recovery"]["continuation_context"]["brief_path"])
        brief = json.loads(brief_path.read_text(encoding="utf-8"))
        # Verify all 5 required consumer fields exist in the continuation brief JSON!
        self.assertEqual(brief["task_id"], "task-track0-new")
        self.assertEqual(brief["continuation"]["governance_matter_id"], "matter-cp12-test")
        self.assertEqual(brief["continuation"]["controller_allocation_id"], "alloc-active-99")
        self.assertEqual(brief["continuation"]["reference_handoff"]["allocation_id"], "alloc-frozen-42")
        self.assertEqual(brief["continuation"]["reference_handoff"]["frozen_commit"], "deadbeef" * 5)
        self.assertEqual(brief["continuation"]["reference_handoff"]["integration_intent"]["intent_id"], "intent-007")
        self.assertIn("lawful_continuation_path", brief)
        self.assertIn("worktree-session", brief["lawful_continuation_path"])


if __name__ == "__main__":
    unittest.main()
