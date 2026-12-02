"""Comprehensive regression tests for Report 25 R1/R2/R3/R4 and D-line Phase 1 (drive_grant_ref & correlation_refs)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from agent_toolchain import agent_session as ag_sess
from agent_toolchain import artifact_delivery as ad
from agent_toolchain import research_guard as rg
from agent_toolchain import research_jobs as rj
from agent_toolchain import research_workspace as rw
from tests.test_report24_remediation import FakeDriveRclone


def _init_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo_dir)], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test"], check=True)
    (repo_dir / "README.md").write_text("# Demo\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)
    return subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True).strip()


# These tests run the delivery/admission flows in-process; the host-terminal kernel facts
# (user namespace, agent ancestry) describe the test runner, not the flows under test.
_HOST_TERMINAL = mock.patch(
    "agent_toolchain.artifact_delivery.host_terminal_violation", return_value=None
)


def setUpModule() -> None:
    _HOST_TERMINAL.start()


def tearDownModule() -> None:
    _HOST_TERMINAL.stop()


class R25DeliveryAndGrantRefTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="at-r25-test-")
        self.root = Path(self.td.name).resolve()
        self.gov_root = self.root / "gov"
        self.ws_state = self.root / "ws_state"
        self.ws_data = self.root / "ws_data"
        self.jobs_state = self.root / "jobs_state"
        self.jobs_stage = self.root / "jobs_stage"
        self.outbox = self.root / "outbox"
        self.outputs = self.root / "outputs"
        for d in (self.outbox, self.outputs):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)

        self.fake_drive = FakeDriveRclone(
            {
                "gdrive:ReviewFolder": "fid_review_001",
                "gdrive:SeriesRoot": "fid_series_001",
            }
        )
        self.ws_cfg = rw.StorageConfig(
            state_root=self.ws_state,
            data_root=self.ws_data,
            rclone_runner=self.fake_drive,
            skip_governed_wc_check_for_test=True,
            governance_root=self.gov_root,
        )
        self.gcfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox,
            controlled_source_roots=(self.outputs, self.outbox),
            storage=self.ws_cfg,
            wc_describe_runner=lambda _p: {"code": "OUTSIDE_CONTROLLER_GOVERNANCE"},
            agy_preflight_runner=lambda: {"agy_version": "1.5.2"},
            delivery_wait_timeout_seconds=0.3,
            delivery_wait_poll_interval_seconds=0.02,
        )
        self.grant_res = ad.register_drive_grant(
            self.gcfg,
            grant_id="review-grant",
            prefix="gdrive:ReviewFolder",
            folder_id="fid_review_001",
            allowed_modes=["canonical-readonly", "managed-worktree", "research-workspace", "legacy-recovery"],
            max_file_bytes=10 * 1024 * 1024,
            max_total_bytes=20 * 1024 * 1024,
        )

    def tearDown(self) -> None:
        self.td.cleanup()

    # ------------------------------------------------------------------
    # R1: Formal task-admission/v1 contract reuse & boundary regressions
    # ------------------------------------------------------------------

    def test_r1_admit_task_e2e_and_boundary_refusals(self) -> None:
        repo = self.root / "canonical_repo"
        _init_git_repo(repo)
        # Admit two real canonical-readonly tasks via formal admit_task(...)
        admit_a = ad.admit_task(
            self.gcfg,
            task_id="task-r1-alpha",
            client_id="agy",
            mode="canonical-readonly",
            repo_path=repo,
            needs_report_output=True,
            delivery_required=True,
            drive_grant_id="review-grant",
        )
        admit_b = ad.admit_task(
            self.gcfg,
            task_id="task-r1-beta",
            client_id="agy",
            mode="canonical-readonly",
            repo_path=repo,
            needs_report_output=True,
            delivery_required=True,
            drive_grant_id="review-grant",
        )
        task_a = admit_a["task"]
        task_b = admit_b["task"]
        outbox_a = Path(task_a["write_scope"]["outbox_dir"])
        outbox_b = Path(task_b["write_scope"]["outbox_dir"])
        self.assertEqual(task_a["correlation_refs"]["wc_ref"], None)
        self.assertEqual(task_a["correlation_refs"]["drive_grant_ref"]["grant_id"], "review-grant")

        rep_a = outbox_a / "alpha-report.md"
        rep_a.write_text("# Alpha Report\nClean content.\n", encoding="utf-8")
        rep_b = outbox_b / "beta-report.md"
        rep_b.write_text("# Beta Report\nClean content.\n", encoding="utf-8")

        crs_a = {
            "session_mode": "canonical-readonly",
            "session_id": task_a["session_id"],
            "task_id": "task-r1-alpha",
            "client_id": "agy",
            "outbox_dir": str(outbox_a),
        }

        # 1. Normal E2E path: strict CRS bound to real admitted task -> request -> host dispatch -> receipt
        with mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_a):
            req_res = ad.request_controlled_delivery(
                self.gcfg,
                source=str(rep_a),
                drive_grant_id="review-grant",
                task_id="task-r1-alpha",
                execute=True,
            )
        self.assertEqual(req_res["status"], "REQUESTED_AWAITING_HOST_EXECUTION")
        self.assertTrue(req_res["dispatched_to_host_worker"])
        self.assertEqual(req_res["delivery"]["client_id"], "agy")
        self.assertEqual(req_res["delivery"]["correlation_refs"]["wc_ref"], None)
        self.assertEqual(req_res["delivery"]["correlation_refs"]["drive_grant_ref"]["grant_id"], "review-grant")
        # Strict CRS next_steps MUST NEVER suggest deliver execute!
        self.assertTrue(all("deliver execute" not in s for s in req_res["next_steps"]))

        disp = ad.dispatch_pending_deliveries(self.gcfg)
        self.assertEqual(disp["dispatched_count"], 1)
        self.assertEqual(disp["dispatched"][0]["status"], "VERIFIED_DELIVERED")
        with mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_a):
            st = ad.status_delivery(self.gcfg, req_res["delivery_id"])
        self.assertEqual(st["status"], "VERIFIED_DELIVERED")
        self.assertIsNotNone(st["final_receipt"])

        # 2. Cross-task refusal: Task A session requesting Task B -> CALLER_TASK_SCOPE_DENIED
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_a),
            self.assertRaises(ad.GovernanceError) as ctx_cross,
        ):
            ad.request_controlled_delivery(
                self.gcfg,
                source=str(rep_b),
                drive_grant_id="review-grant",
                task_id="task-r1-beta",
            )
        self.assertEqual(ctx_cross.exception.code, "CALLER_TASK_SCOPE_DENIED")

        # 3. Outbox directory replaced (new inode at same path; keep old dir allocated to prevent ext4 inode reuse) -> DELIVER_TOCTOU_REFUSED
        outbox_a.rename(self.root / "outbox_a_old_inode")
        outbox_a.mkdir(mode=0o700)
        (outbox_a / "alpha-report.md").write_text("# Replaced\n", encoding="utf-8")
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_a),
            self.assertRaises(ad.GovernanceError) as ctx_swap,
        ):
            ad.request_controlled_delivery(
                self.gcfg,
                source=str(outbox_a / "alpha-report.md"),
                drive_grant_id="review-grant",
                task_id="task-r1-alpha",
            )
        self.assertEqual(ctx_swap.exception.code, "DELIVER_TOCTOU_REFUSED")

        # 4. Expired / HANDED_OFF task state -> TASK_STATE_NOT_DELIVERABLE
        ad._update_task_record(
            self.gcfg,
            "task-r1-beta",
            lambda rec: rec.update({"state": "HANDED_OFF"}),
            audit_event="test_mark_handed_off",
        )
        crs_b = {
            "session_mode": "canonical-readonly",
            "session_id": task_b["session_id"],
            "task_id": "task-r1-beta",
            "client_id": "agy",
            "outbox_dir": str(outbox_b),
        }
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_b),
            self.assertRaises(ad.GovernanceError) as ctx_exp,
        ):
            ad.request_controlled_delivery(
                self.gcfg,
                source=str(rep_b),
                drive_grant_id="review-grant",
                task_id="task-r1-beta",
            )
        self.assertEqual(ctx_exp.exception.code, "TASK_STATE_NOT_DELIVERABLE")

        # 5. Historical task compatibility (outbox_dev=None, outbox_ino=None) -> still succeeds with O_NOFOLLOW
        admit_hist = ad.admit_task(
            self.gcfg,
            task_id="task-r1-historical",
            client_id="agy",
            mode="canonical-readonly",
            repo_path=repo,
            needs_report_output=True,
            delivery_required=True,
            drive_grant_id="review-grant",
        )
        ad._update_task_record(
            self.gcfg,
            "task-r1-historical",
            lambda rec: rec["write_scope"].update({"outbox_dev": None, "outbox_ino": None}),
            audit_event="test_historical_task_compat",
        )
        hist_ob = Path(admit_hist["task"]["write_scope"]["outbox_dir"])
        hist_rep = hist_ob / "hist.md"
        hist_rep.write_text("# Historical\n", encoding="utf-8")
        crs_hist = {
            "session_mode": "canonical-readonly",
            "session_id": admit_hist["task"]["session_id"],
            "task_id": "task-r1-historical",
            "client_id": "agy",
            "outbox_dir": str(hist_ob),
        }
        with mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_hist):
            hist_res = ad.request_controlled_delivery(
                self.gcfg,
                source=str(hist_rep),
                drive_grant_id="review-grant",
                task_id="task-r1-historical",
            )
        self.assertTrue(hist_res["ok"])
        self.assertEqual(hist_res["delivery"]["task_id"], "task-r1-historical")

    # ------------------------------------------------------------------
    # R2: Unified Principal Resolution & Cross-Task Isolation
    # ------------------------------------------------------------------

    def test_r2_principal_isolation_list_status_recover_and_managed_wt(self) -> None:
        # 1. Create a strict_crs delivery for session A and another for session B
        ob_a = self.outbox / "crs_a"
        ob_b = self.outbox / "crs_b"
        ob_a.mkdir(mode=0o700)
        ob_b.mkdir(mode=0o700)
        f_a = ob_a / "a.md"
        f_b = ob_b / "b.md"
        f_a.write_text("A content\n", encoding="utf-8")
        f_b.write_text("B content\n", encoding="utf-8")

        crs_a = {"session_mode": "canonical-readonly", "session_id": "sess-a", "task_id": None, "client_id": "agy", "outbox_dir": str(ob_a)}
        crs_b = {"session_mode": "canonical-readonly", "session_id": "sess-b", "task_id": None, "client_id": "agy", "outbox_dir": str(ob_b)}

        with mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_a):
            dlv_a = ad.request_controlled_delivery(self.gcfg, source=str(f_a), drive_grant_id="review-grant")
        with mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_b):
            dlv_b = ad.request_controlled_delivery(self.gcfg, source=str(f_b), drive_grant_id="review-grant")

        did_a = dlv_a["delivery_id"]
        did_b = dlv_b["delivery_id"]

        # strict_crs A: list sees ONLY did_a (never did_b!); include_all=True refused; status/recover on did_b refused!
        with mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_a):
            listed_a = ad.list_deliveries(self.gcfg)
            self.assertEqual([d["delivery_id"] for d in listed_a["deliveries"]], [did_a])
            with self.assertRaises(ad.GovernanceError) as c_all:
                ad.list_deliveries(self.gcfg, include_all=True)
            self.assertEqual(c_all.exception.code, "UNTRUSTED_CALLER_CONTEXT")
            with self.assertRaises(ad.GovernanceError) as c_st:
                ad.status_delivery(self.gcfg, did_b)
            self.assertEqual(c_st.exception.code, "CALLER_TASK_SCOPE_DENIED")
            with self.assertRaises(ad.GovernanceError) as c_rec:
                ad.recover_delivery(self.gcfg, did_b)
            self.assertEqual(c_rec.exception.code, "CALLER_TASK_SCOPE_DENIED")

        # bare_client_session: CANNOT status/list/recover strict_crs deliveries, CANNOT claim task_id!
        bare_list = ad.list_deliveries(self.gcfg)
        self.assertEqual(bare_list["principal_type"], "bare_client_session")
        self.assertEqual(bare_list["deliveries"], [])
        with self.assertRaises(ad.GovernanceError) as c_bare_st:
            ad.status_delivery(self.gcfg, did_a)
        self.assertEqual(c_bare_st.exception.code, "CALLER_TASK_SCOPE_DENIED")
        with self.assertRaises(ad.GovernanceError) as c_bare_rec:
            ad.recover_delivery(self.gcfg, did_a)
        self.assertEqual(c_bare_rec.exception.code, "CALLER_TASK_SCOPE_DENIED")
        bare_src = self.outputs / "bare.md"
        bare_src.write_text("bare\n", encoding="utf-8")
        with self.assertRaises(ad.GovernanceError) as c_bare_tid:
            ad.request_controlled_delivery(self.gcfg, source=str(bare_src), drive_grant_id="review-grant", task_id="task-any")
        self.assertEqual(c_bare_tid.exception.code, "CALLER_TASK_SCOPE_DENIED")

        # host_admin: list_deliveries(include_all=True) sees both did_a and did_b
        admin_list = ad.list_deliveries(self.gcfg, include_all=True)
        self.assertEqual(admin_list["principal_type"], "host_admin")
        self.assertEqual({d["delivery_id"] for d in admin_list["deliveries"]}, {did_a, did_b})

        # 2. managed_worktree_agent: real Controller host-check + describe -> records real client_id & allocation_id (never "unknown")
        wt_dir = self.root / "linked_wt_1"
        wt_dir.mkdir(mode=0o700)
        wt_rep = wt_dir / "wt-report.md"
        wt_rep.write_text("# Managed WT\n", encoding="utf-8")
        self_ident = rw.current_process_identity()
        wt_cfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox,
            controlled_source_roots=(self.outputs,),
            storage=self.ws_cfg,
            wc_describe_runner=lambda _p: {
                "code": "WRITER_SESSION_DESCRIBED",
                "role": "linked",
                "repository_path": str(self.root / "canonical_repo"),
                "worktree_path": str(wt_dir),
                "allocation_id": "alloc-wt-001",
                "task_key": "smallcap-track",
                "authority_key": "auth-key-001",
                "owner": "agy",
                "lifecycle": "ACTIVE",
                "lease": {
                    "lease_id": "lease-001",
                    "holder": {**self_ident, "client_id": "agy", "session_id": "wt-sess-1"},
                },
            },
            wc_host_check_runner=lambda _p: {
                "ok": True,
                "authenticated": True,
                "allocation_id": "alloc-wt-001",
                "holder": {**self_ident, "client_id": "agy", "session_id": "wt-sess-1"},
            },
        )
        wt_dlv = ad.request_controlled_delivery(wt_cfg, source=str(wt_rep), drive_grant_id="review-grant", execute=True)
        rec = wt_dlv["delivery"]
        self.assertEqual(rec["client_id"], "agy")
        self.assertNotEqual(rec["client_id"], "unknown")
        self.assertEqual(rec["caller_binding"]["principal_type"], "managed_worktree_agent")
        self.assertEqual(rec["caller_binding"]["allocation_id"], "alloc-wt-001")
        self.assertEqual(rec["caller_binding"]["task_key"], "smallcap-track")
        self.assertEqual(rec["caller_binding"]["authority_key"], "auth-key-001")
        self.assertEqual(rec["caller_binding"]["owner"], "agy")
        self.assertEqual(rec["correlation_refs"]["wc_ref"]["allocation_id"], "alloc-wt-001")

        # Unknown/forbidden provider in managed-worktree host-check -> fail-closed!
        bad_wt_cfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox,
            storage=self.ws_cfg,
            wc_describe_runner=wt_cfg.wc_describe_runner,
            wc_host_check_runner=lambda _p: {
                "ok": True,
                "authenticated": True,
                "allocation_id": "alloc-wt-001",
                "holder": {**self_ident, "client_id": "unknown", "session_id": "wt-sess-bad"},
            },
        )
        with self.assertRaises(ad.GovernanceError) as c_bad:
            ad.list_deliveries(bad_wt_cfg)
        self.assertEqual(c_bad.exception.code, "UNTRUSTED_CALLER_CONTEXT")

        # 3. research_guard.py MUST deny `deliver list --all` and `deliver dispatch-pending`!
        can_root = self.root / "can_guard"
        can_root.mkdir()
        fake_home = self.root / "guard_home"
        (fake_home / "bin").mkdir(parents=True)
        fake_as = fake_home / "bin" / "agent-session"
        fake_as.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_as.chmod(0o755)
        with mock.patch.object(Path, "home", return_value=fake_home):
            for denied_cmd in (
                "agent-session deliver list --all --json",
                "agent-session deliver dispatch-pending --json",
            ):
                ok_g, _err_g, _rw_g = rg._validate_and_rewrite_canonical_command(
                    denied_cmd,
                    canonical_root=can_root,
                    base_dir=can_root,
                    allowed_roots=(can_root, ob_a),
                    forbidden_roots=(),
                )
                self.assertFalse(ok_g, denied_cmd)

    # ------------------------------------------------------------------
    # R3: Real --wait, Claim-Before-Run Crash Recovery, Revocation, Unified Dispatcher
    # ------------------------------------------------------------------

    def test_r3_wait_crash_recovery_revocation_and_unified_dispatcher(self) -> None:
        crs_ob = self.outbox / "crs_r3"
        crs_ob.mkdir(mode=0o700)
        rep1 = crs_ob / "wait-ok.md"
        rep1.write_text("# Wait Success\n", encoding="utf-8")
        crs_sess = {"session_mode": "canonical-readonly", "session_id": "sess-r3", "task_id": None, "client_id": "agy", "outbox_dir": str(crs_ob)}

        # 1. Real --wait receiving host dispatch receipt via hook
        def _host_dispatch_hook(_did: str) -> None:
            # Simulate host dispatcher running outside strict_crs
            with mock.patch.object(rw, "find_matching_ancestor_session", return_value=None):
                ad.dispatch_pending_deliveries(self.gcfg)

        wait_cfg = ad.GovernanceConfig(
            **{
                **self.gcfg.__dict__,
                "delivery_wait_hook": _host_dispatch_hook,
                "delivery_wait_timeout_seconds": 2.0,
                "delivery_wait_poll_interval_seconds": 0.01,
            }
        )
        with mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_sess):
            res_wait = ad.request_controlled_delivery(
                wait_cfg, source=str(rep1), drive_grant_id="review-grant", execute=True, wait=True
            )
        self.assertEqual(res_wait["status"], "VERIFIED_DELIVERED")
        self.assertTrue(res_wait["wait_completed"])
        self.assertFalse(res_wait["wait_timed_out"])
        self.assertIsNotNone(res_wait.get("receipt"))
        self.assertEqual(res_wait["next_steps"], [])

        # 2. Real --wait timeout -> honest REQUESTED_AWAITING_HOST_EXECUTION + wait_timed_out=True + reachable next_steps
        rep2 = crs_ob / "wait-timeout.md"
        rep2.write_text("# Wait Timeout\n", encoding="utf-8")
        with mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_sess):
            res_to = ad.request_controlled_delivery(
                self.gcfg, source=str(rep2), drive_grant_id="review-grant", execute=True, wait=True
            )
        self.assertEqual(res_to["status"], "REQUESTED_AWAITING_HOST_EXECUTION")
        self.assertFalse(res_to["wait_completed"])
        self.assertTrue(res_to["wait_timed_out"])
        self.assertTrue(all("deliver execute" not in s for s in res_to["next_steps"]))
        did_to = res_to["delivery_id"]

        # 3. Live claim conflict -> skipped; Dead PID crash after claim -> auto-reclaimed & completed!
        rec, key, mpath, _ap, lp, _pd = ad.load_and_verify_delivery(self.gcfg, did_to)
        with rw._file_lock(lp):
            rec["host_dispatch"]["state"] = "CLAIMED"
            rec["host_dispatch"]["claim_owner_process"] = rw.current_process_identity()
            ad._sign_and_write_delivery(mpath, rec, key)
        live_disp = ad.dispatch_pending_deliveries(self.gcfg, delivery_id=did_to)
        self.assertEqual(live_disp["dispatched_count"], 0)
        self.assertEqual(live_disp["skipped_live_count"], 1)

        # Now inject dead PID -> must reclaim and complete!
        rec, key, mpath, _ap, lp, _pd = ad.load_and_verify_delivery(self.gcfg, did_to)
        with rw._file_lock(lp):
            rec["host_dispatch"]["state"] = "CLAIMED"
            rec["host_dispatch"]["claim_owner_process"] = {
                "pid": 999999,
                "boot_id": rw.read_boot_id(),
                "start_ticks": 1,
            }
            ad._sign_and_write_delivery(mpath, rec, key)
        crash_disp = ad.dispatch_pending_deliveries(self.gcfg, delivery_id=did_to)
        self.assertEqual(crash_disp["dispatched_count"], 1)
        self.assertTrue(crash_disp["dispatched"][0]["reclaimed_from_crash"])
        self.assertEqual(crash_disp["dispatched"][0]["status"], "VERIFIED_DELIVERED")

        # Repeated wakeup/dispatch is idempotent (0 additional uploads)
        copies_before = self.fake_drive.copy_calls
        dup_disp = ad.dispatch_pending_deliveries(self.gcfg, delivery_id=did_to)
        self.assertEqual(dup_disp["dispatched_count"], 0)
        self.assertEqual(self.fake_drive.copy_calls, copies_before)

        # 4. Mid-queue grant revocation -> dispatch fails with DRIVE_GRANT_REVOKED (0 uploads)
        rep3 = crs_ob / "revoked-midqueue.md"
        rep3.write_text("# Mid Queue Revoke\n", encoding="utf-8")
        with mock.patch.object(rw, "find_matching_ancestor_session", return_value=crs_sess):
            res_rev = ad.request_controlled_delivery(
                self.gcfg, source=str(rep3), drive_grant_id="review-grant", execute=True
            )
        ad.revoke_drive_grant(self.gcfg, "review-grant", reason="mid-queue revoke test")
        copies_before_rev = self.fake_drive.copy_calls
        rev_disp = ad.dispatch_pending_deliveries(self.gcfg, delivery_id=res_rev["delivery_id"])
        self.assertEqual(rev_disp["dispatched_count"], 0)
        self.assertEqual(rev_disp["failed_count"], 1)
        self.assertEqual(rev_disp["failed"][0]["code"], "DRIVE_GRANT_REVOKED")
        self.assertEqual(self.fake_drive.copy_calls, copies_before_rev)

        # 5. Unified install_job_dispatcher (isolated unit_dir, enable=False) watches BOTH triggers & runs BOTH dispatchers
        fake_bin_dir = self.root / "fake_bins"
        fake_bin_dir.mkdir()
        fake_rw = fake_bin_dir / "research-workspace"
        fake_as = fake_bin_dir / "agent-session"
        for b in (fake_rw, fake_as):
            b.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            b.chmod(0o755)
        unit_dir = self.root / "systemd_units"
        jcfg = rj.JobStorageConfig(
            state_root=self.jobs_state,
            staging_root=self.jobs_stage,
            ws_config=self.ws_cfg,
            governance_root=self.gov_root,
            skip_caller_boundary_check_for_test=True,
        )
        inst = rj.install_job_dispatcher(
            jcfg, unit_dir=unit_dir, rw_bin=fake_rw, agent_session_bin=fake_as, enable=False
        )
        self.assertFalse(inst["systemd_activated"])
        path_txt = (unit_dir / rj.DISPATCHER_PATH_UNIT).read_text(encoding="utf-8")
        svc_txt = (unit_dir / rj.DISPATCHER_SERVICE_UNIT).read_text(encoding="utf-8")
        self.assertIn(str(self.jobs_state / "jobs" / ".dispatch-trigger"), path_txt)
        self.assertIn(str(self.gov_root / "deliveries" / ".dispatch-trigger"), path_txt)
        self.assertIn("job", svc_txt)
        self.assertIn("dispatch-pending", svc_txt)
        self.assertIn("deliver", svc_txt)

    def test_r3_research_jobs_claim_before_run_crash_recovery(self) -> None:
        in_dir = self.root / "rj_inputs"
        in_dir.mkdir()
        (in_dir / "a.txt").write_text("hello\n", encoding="utf-8")
        jcfg = rj.JobStorageConfig(
            state_root=self.jobs_state,
            staging_root=self.jobs_stage,
            ws_config=self.ws_cfg,
            governance_root=self.gov_root,
            skip_caller_boundary_check_for_test=True,
        )
        rj.register_policy(
            jcfg,
            {
                "policy_id": "pol-r3-crash",
                "allowed_clients": ["agy"],
                "allowed_input_roots": [str(in_dir)],
            },
        )
        sub = rj.submit_job(
            jcfg,
            {
                "policy_id": "pol-r3-crash",
                "task_id": "task-r3-crash",
                "idempotency_key": "idem-r3-crash",
                "prompt": {"title": "Test", "brief_markdown": "Do research."},
            },
        )
        jid = sub["job"]["job_id"]
        rj.request_host_dispatch(jcfg, jid, no_deliver=True)

        # Simulate dispatcher crash AFTER claiming (dead PID in claim_owner_process)
        rec, key, mpath, _ap, lpath = rj._load_and_verify_job(jcfg, jid)
        with rw._file_lock(lpath):
            rec["host_dispatch"]["state"] = "CLAIMED"
            rec["host_dispatch"]["claim_owner_process"] = {
                "pid": 999998,
                "boot_id": rw.read_boot_id(),
                "start_ticks": 1,
            }
            rj._sign_and_write_job(mpath, rec, key)

        with mock.patch.object(
            rj,
            "run_job",
            return_value={"ok": True, "job": {"job_id": jid, "state": "COMPLETE", "delivery_status": None}},
        ) as m_run:
            disp = rj.dispatch_pending_jobs(jcfg, job_id=jid)
        self.assertEqual(disp["dispatched_count"], 1)
        self.assertTrue(disp["dispatched"][0]["reclaimed_from_crash"])
        m_run.assert_called_once()

    # ------------------------------------------------------------------
    # R4: probe_coordination_live canonical fix + continue_task --reference-handoff-worktree
    # ------------------------------------------------------------------

    def test_r4_probe_canonical_remediation_and_continue_reference_handoff(self) -> None:
        can_repo = self.root / "can_r4"
        _init_git_repo(can_repo)
        fake_nexus = self.root / "fake_nexus"
        fake_nexus.write_text('#!/bin/sh\necho \'{"error":"unauthenticated"}\'\nexit 2\n', encoding="utf-8")
        fake_nexus.chmod(0o755)

        scfg = ag_sess.SessionLaunchConfig(
            storage=self.ws_cfg,
            qp_nexus_bin=fake_nexus,
            wc_describe_runner=lambda _p: {
                "code": "BLOCK_CANONICAL",
                "role": "canonical",
                "canonical_protected": True,
                "repository_path": str(can_repo),
                "worktree_path": str(can_repo),
            },
        )
        probe = ag_sess.probe_coordination_live(path=can_repo, config=scfg)
        self.assertFalse(probe["ok"])
        self.assertTrue(probe["target_is_canonical"])
        self.assertNotIn(f"--mode managed-worktree --path {can_repo}", probe["remediation"])
        self.assertIn("worktree-controller status", probe["remediation"])
        self.assertIn("worktree-controller acquire --help", probe["remediation"])

        # continue_task with frozen HANDOFF_READY reference worktree + separate ACTIVE linked worktree
        frozen_wt = self.root / "frozen_handoff_wt"
        frozen_oid = _init_git_repo(frozen_wt)
        active_wt = self.root / "active_linked_wt"
        _init_git_repo(active_wt)
        resume_calls: list[object] = []

        def _wc_desc(p: Path) -> dict[str, object]:
            rp = p.resolve()
            if rp == frozen_wt:
                return {
                    "code": "WRITER_SESSION_DESCRIBED",
                    "role": "linked",
                    "repository_path": str(can_repo),
                    "worktree_path": str(frozen_wt),
                    "allocation_id": "alloc-frozen-ae4e",
                    "lifecycle": "HANDOFF_READY",
                    "owner": "agy",
                    "task_key": "smallcap-v1",
                }
            if rp == active_wt:
                return {
                    "code": "WRITER_SESSION_DESCRIBED",
                    "role": "linked",
                    "repository_path": str(can_repo),
                    "worktree_path": str(active_wt),
                    "allocation_id": "alloc-active-new",
                    "lifecycle": "ACTIVE",
                    "owner": "agy",
                    "task_key": "smallcap-v1-cont",
                }
            return {"code": "OUTSIDE_CONTROLLER_GOVERNANCE"}

        cont_cfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox,
            storage=self.ws_cfg,
            wc_describe_runner=_wc_desc,
            wc_status_runner=lambda _r: {
                "worktrees": [
                    {
                        "path": str(frozen_wt),
                        "head_oid": frozen_oid,
                        "integration_intent": {"state": "QUEUED", "intent_id": "int-001"},
                    }
                ]
            },
            wc_resume_runner=lambda *a: resume_calls.append(a) or {},
            agy_preflight_runner=lambda: {"agy_version": "1.5.2"},
        )
        cont = ad.continue_task(
            cont_cfg,
            from_conversation_id="conv-orig-123",
            governance_matter_id="matter-cp12",
            to_mode="managed-worktree",
            worktree_path=active_wt,
            reference_handoff_worktree=frozen_wt,
            summary="Continue from frozen handoff without mutating HANDOFF_READY",
        )
        self.assertTrue(cont["ok"])
        self.assertEqual(resume_calls, [])  # Frozen worktree NEVER mutated!
        ref_info = cont["reference_handoff"]
        self.assertEqual(ref_info["allocation_id"], "alloc-frozen-ae4e")
        self.assertEqual(ref_info["frozen_commit"], frozen_oid)
        self.assertEqual(ref_info["lifecycle"], "HANDOFF_READY")
        self.assertFalse(ref_info["lifecycle_mutated"])
        self.assertEqual(ref_info["integration_intent"]["state"], "QUEUED")

        # Verify 0600 SHA-256-bound continuation brief contents
        cont_ctx = cont["task"]["recovery"]["continuation_context"]
        brief_path = Path(cont_ctx["brief_path"])
        self.assertEqual(stat.S_IMODE(brief_path.lstat().st_mode), 0o600)
        brief_doc = json.loads(brief_path.read_text(encoding="utf-8"))
        self.assertEqual(
            hashlib.sha256(rw.canonical_json_bytes(brief_doc)).hexdigest(),
            cont_ctx["brief_sha256"],
        )
        self.assertEqual(brief_doc["continuation"]["origin_conversation_id"], "conv-orig-123")
        self.assertEqual(brief_doc["continuation"]["governance_matter_id"], "matter-cp12")
        self.assertEqual(brief_doc["continuation"]["reference_handoff"]["frozen_commit"], frozen_oid)
        self.assertEqual(brief_doc["continuation"]["reference_handoff"]["allocation_id"], "alloc-frozen-ae4e")

    # ------------------------------------------------------------------
    # D-line Phase 1: drive_grant_ref + legacy dual-format + correlation_refs
    # ------------------------------------------------------------------

    def test_dline_drive_grant_ref_dual_format_and_correlation_refs(self) -> None:
        g_series = ad.register_drive_grant(
            self.gcfg,
            grant_id="series-grant-v1",
            prefix="gdrive:SeriesRoot",
            folder_id="fid_series_001",
            allowed_modes=["research-workspace", "canonical-readonly"],
            max_file_bytes=8 * 1024 * 1024,
            max_total_bytes=16 * 1024 * 1024,
        )["grant"]
        g_sha = g_series["grant_sha256"]

        in_dir = self.root / "dline_in"
        in_dir.mkdir()
        (in_dir / "doc.txt").write_text("ok\n", encoding="utf-8")
        jcfg = rj.JobStorageConfig(
            state_root=self.jobs_state,
            staging_root=self.jobs_stage,
            ws_config=self.ws_cfg,
            governance_root=self.gov_root,
            skip_caller_boundary_check_for_test=True,
        )

        # 1. Monotonic narrowing violation -> POLICY_EXCEEDS_GRANT_QUOTA
        with self.assertRaises(rj.JobError) as cq:
            rj.register_policy(
                jcfg,
                {
                    "policy_id": "pol-dref-over",
                    "allowed_clients": ["agy"],
                    "allowed_input_roots": [str(in_dir)],
                    "drive_grant_ref": {
                        "grant_id": "series-grant-v1",
                        "grant_sha256": g_sha,
                        "governance_root": str(self.gov_root),
                        "allowed_subdir_pattern": r"^Run-[0-9]+$",
                        "max_file_bytes": 12 * 1024 * 1024,
                        "max_total_bytes": 16 * 1024 * 1024,
                    },
                },
            )
        self.assertEqual(cq.exception.code, "POLICY_EXCEEDS_GRANT_QUOTA")

        # 2. Wrong grant_sha256 -> GRANT_INTEGRITY_VIOLATION
        with self.assertRaises(rj.JobError) as cs:
            rj.register_policy(
                jcfg,
                {
                    "policy_id": "pol-dref-badsha",
                    "allowed_clients": ["agy"],
                    "allowed_input_roots": [str(in_dir)],
                    "drive_grant_ref": {
                        "grant_id": "series-grant-v1",
                        "grant_sha256": "0" * 64,
                        "governance_root": str(self.gov_root),
                        "allowed_subdir_pattern": r"^Run-[0-9]+$",
                    },
                },
            )
        self.assertEqual(cs.exception.code, "GRANT_INTEGRITY_VIOLATION")

        # 3. Valid drive_grant_ref policy -> registers cleanly, submits job with correlation_refs (wc_ref=None!)
        pol = rj.register_policy(
            jcfg,
            {
                "policy_id": "pol-dref-v2",
                "allowed_clients": ["agy"],
                "allowed_input_roots": [str(in_dir)],
                "drive_grant_ref": {
                    "grant_id": "series-grant-v1",
                    "grant_sha256": g_sha,
                    "governance_root": str(self.gov_root),
                    "allowed_subdir_pattern": r"^Run-[0-9]+$",
                    "denied_folder_ids": ["fid_denied_extra"],
                    "max_file_bytes": 4 * 1024 * 1024,
                    "max_total_bytes": 8 * 1024 * 1024,
                },
            },
        )["policy"]
        self.assertEqual(pol["drive_grant_ref"]["grant_id"], "series-grant-v1")
        self.assertEqual(pol["drive_grant_ref"]["grant_sha256"], g_sha)

        sub = rj.submit_job(
            jcfg,
            {
                "policy_id": "pol-dref-v2",
                "task_id": "task-dref-01",
                "idempotency_key": "idem-dref-01",
                "drive_delivery": {"subdir_name": "Run-1", "source": "deliverables"},
                "prompt": {"title": "Series", "brief_markdown": "Run analysis."},
            },
        )["job"]
        self.assertIsNone(sub["correlation_refs"]["wc_ref"])
        self.assertEqual(sub["correlation_refs"]["drive_grant_ref"]["grant_id"], "series-grant-v1")
        self.assertEqual(sub["correlation_refs"]["drive_grant_ref"]["grant_sha256"], g_sha)
        self.assertEqual(sub["correlation_refs"]["drive_grant_ref"]["target_folder_id"], "fid_series_001")

        # 4. Legacy drive_parent_grant policy (universe-u3-2a-r1 style) remains 100% compatible!
        legacy_pol = rj.register_policy(
            jcfg,
            {
                "policy_id": "universe-u3-2a-r1",
                "allowed_clients": ["agy"],
                "allowed_input_roots": [str(in_dir)],
                "drive_parent_grant": {
                    "remote": "gdrive:",
                    "parent_prefix": "SeriesRoot",
                    "parent_folder_id": "fid_series_001",
                    "allowed_subdir_pattern": r"^U3-[0-9]+$",
                    "drive_grant_id": None,
                },
            },
        )["policy"]
        self.assertNotIn("drive_grant_ref", legacy_pol)
        legacy_sub = rj.submit_job(
            jcfg,
            {
                "policy_id": "universe-u3-2a-r1",
                "task_id": "task-u3-legacy",
                "idempotency_key": "idem-u3-legacy",
                "drive_delivery": {"subdir_name": "U3-1", "source": "deliverables"},
                "prompt": {"title": "Legacy", "brief_markdown": "Run legacy."},
            },
        )["job"]
        self.assertIsNone(legacy_sub["correlation_refs"]["wc_ref"])
        self.assertEqual(legacy_sub["correlation_refs"]["drive_grant_ref"]["target_folder_id"], "fid_series_001")

        # 5. Revoking single-source drive-grant/v1 blocks BOTH new drive_grant_ref AND legacy unlinked policy!
        ad.revoke_drive_grant(self.gcfg, "series-grant-v1", reason="d-line revocation test")
        with self.assertRaises(rj.JobError) as cr1:
            rj._assert_job_policy_active(jcfg, {"policy_id": "pol-dref-v2", "policy_sha256": pol["policy_sha256"]})
        self.assertEqual(cr1.exception.code, "DRIVE_GRANT_REVOKED")
        with self.assertRaises(rj.JobError) as cr2:
            rj._assert_job_policy_active(
                jcfg, {"policy_id": "universe-u3-2a-r1", "policy_sha256": legacy_pol["policy_sha256"]}
            )
        self.assertEqual(cr2.exception.code, "DRIVE_GRANT_REVOKED")

    def test_cli_new_flags_parser(self) -> None:
        p = ag_sess.build_subcommand_parser()
        a_list = p.parse_args(["deliver", "list", "--all", "--json"])
        self.assertTrue(a_list.all)
        a_dp = p.parse_args(["deliver", "dispatch-pending", "--max-deliveries", "4", "--json"])
        self.assertEqual(a_dp.deliver_action, "dispatch-pending")
        self.assertEqual(a_dp.max_deliveries, 4)
        a_cont = p.parse_args(
            [
                "task",
                "continue",
                "--from-conversation-id",
                "c1",
                "--path",
                "/tmp/active",
                "--reference-handoff-worktree",
                "/tmp/frozen",
            ]
        )
        self.assertEqual(a_cont.reference_handoff_worktree, Path("/tmp/frozen"))


if __name__ == "__main__":
    unittest.main()
