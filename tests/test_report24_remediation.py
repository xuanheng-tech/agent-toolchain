"""Focused unit tests for Report 24 remediation (A-line delivery, D-line revocation, E-line doctor checks)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from agent_toolchain import agent_session as ag_sess
from agent_toolchain import artifact_delivery as ad
from agent_toolchain import research_guard as rg
from agent_toolchain import research_jobs as rj
from agent_toolchain import research_workspace as rw
from agent_toolchain import workflow_health as wh

# These tests run the delivery/admission flows in-process; the host-terminal kernel facts
# (user namespace, agent ancestry) describe the test runner, not the flows under test.
_HOST_TERMINAL = mock.patch(
    "agent_toolchain.artifact_delivery.host_terminal_violation", return_value=None
)


def setUpModule() -> None:
    _HOST_TERMINAL.start()


def tearDownModule() -> None:
    _HOST_TERMINAL.stop()


class FakeDriveRclone:
    """In-memory Google Drive simulator supporting lsjson/about/copy/cat/mkdir."""

    def __init__(self, folders: dict[str, str]) -> None:
        self.folders = dict(folders)  # "gdrive:Prefix" -> folder_id
        self.files: dict[tuple[str, str], dict[str, object]] = {}  # (folder_id, rel_path) -> entry
        self.copy_calls = 0

    def put_remote(self, folder_id: str, rel_path: str, raw: bytes, file_id: str = "remfile001") -> None:
        self.files[(folder_id, rel_path)] = {
            "ID": file_id,
            "Path": rel_path,
            "Name": Path(rel_path).name,
            "Size": len(raw),
            "ModTime": "2026-11-29T03:33:38.774Z",
            "MimeType": "text/markdown",
            "Hashes": {"md5": hashlib.md5(raw).hexdigest()},
            "_raw": raw,
        }

    def __call__(self, args: list[str]) -> tuple[int, str, str]:
        cmd = args[0]
        if cmd == "about":
            return 0, "Total: 100G\n", ""
        if cmd == "lsjson":
            if "--dirs-only" in args:
                parent_fid = args[args.index("--drive-root-folder-id") + 1] if "--drive-root-folder-id" in args else None
                children = []
                for full_spec, fid in self.folders.items():
                    _r, _, pref = full_spec.partition(":")
                    parts = [p for p in pref.split("/") if p]
                    if parent_fid is None:
                        if len(parts) == 1:
                            children.append({"ID": fid, "IsDir": True, "Name": parts[0]})
                        elif len(parts) > 1:
                            # Intermediate parent folder
                            children.append({"ID": f"mid_{parts[0]}", "IsDir": True, "Name": parts[0]})
                    else:
                        if len(parts) == 2 and parent_fid == f"mid_{parts[0]}":
                            children.append({"ID": fid, "IsDir": True, "Name": parts[1]})
                seen_names = set()
                deduped = []
                for ch in children:
                    if ch["Name"] not in seen_names:
                        seen_names.add(ch["Name"])
                        deduped.append(ch)
                return 0, json.dumps(deduped), ""
            if "--stat" in args:
                target = args[-1]
                fid = self.folders.get(target)
                if not fid:
                    return 1, "", f"not found: {target}"
                return 0, json.dumps({"ID": fid, "IsDir": True, "Name": Path(target).name}), ""
            fid_idx = args.index("--drive-root-folder-id") + 1
            fid = args[fid_idx]
            target = args[-1]
            _rem, _, sub = target.partition(":")
            sub = sub.strip("/")
            out = []
            for (f_id, rel), meta in self.files.items():
                if f_id != fid:
                    continue
                if sub:
                    if not rel.startswith(sub + "/"):
                        continue
                    rel_out = rel[len(sub) + 1 :]
                else:
                    rel_out = rel
                entry = {k: v for k, v in meta.items() if k != "_raw"}
                entry["Path"] = rel_out
                out.append(entry)
            return 0, json.dumps(out), ""
        if cmd == "copy":
            dry = "--dry-run" in args
            fid = args[args.index("--drive-root-folder-id") + 1]
            src_dir = Path(args[-2])
            target = args[-1]
            _rem, _, sub = target.partition(":")
            sub = sub.strip("/")
            if not dry:
                self.copy_calls += 1
                for fp in src_dir.rglob("*"):
                    if fp.is_file():
                        rel = fp.relative_to(src_dir).as_posix()
                        full_rel = f"{sub}/{rel}" if sub else rel
                        if (fid, full_rel) not in self.files:
                            self.put_remote(fid, full_rel, fp.read_bytes(), file_id=f"up-{len(self.files) + 1}")
            return 0, "", ""
        if cmd == "cat":
            fid = args[args.index("--drive-root-folder-id") + 1]
            target = args[-1]
            _rem, _, rel = target.partition(":")
            rel = rel.strip("/")
            entry = self.files.get((fid, rel))
            if not entry:
                return 1, "", "object not found"
            return 0, bytes(entry["_raw"]).decode("utf-8"), ""
        return 1, "", f"unsupported rclone cmd: {cmd}"


class Report24RemediationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory(prefix="at-r24-test-")
        self.root = Path(self.td.name).resolve()
        self.gov_root = self.root / "gov"
        self.ws_state = self.root / "ws_state"
        self.ws_data = self.root / "ws_data"
        self.jobs_state = self.root / "jobs_state"
        self.jobs_stage = self.root / "jobs_stage"
        self.outbox = self.root / "outbox"
        self.outputs = self.root / "outputs"
        self.docs = self.root / "docs_cn"
        for d in (self.outbox, self.outputs, self.docs):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.fake_drive = FakeDriveRclone(
            {
                "gdrive:ReviewFolder": "fid_review_001",
                "gdrive:Org/SeriesA": "fid_series_a",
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
            controlled_source_roots=(self.outputs, self.docs, self.outbox),
            storage=self.ws_cfg,
            wc_describe_runner=lambda _p: {"code": "OUTSIDE_CONTROLLER_GOVERNANCE"},
        )
        ad.register_drive_grant(
            self.gcfg,
            grant_id="review-grant",
            prefix="gdrive:ReviewFolder",
            folder_id="fid_review_001",
            allowed_modes=["canonical-readonly", "managed-worktree", "research-workspace", "legacy-recovery"],
        )

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_controlled_delivery_utf8_execute_idempotent_and_status(self) -> None:
        src = self.docs / "市场行情与策略综合研报-2026-11-29.md"
        src.write_text("# 研报\n正文内容正常，无凭据。\n", encoding="utf-8")

        res = ad.request_controlled_delivery(
            self.gcfg,
            source=str(src),
            drive_grant_id="review-grant",
            subpath="2026-11-29",
            idempotency_key="idem-cn-report-01",
            execute=True,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "VERIFIED_DELIVERED")
        self.assertIsNotNone(res.get("dry_run_receipt"))
        self.assertEqual(self.fake_drive.copy_calls, 1)
        did = res["delivery_id"]

        # Idempotent replay with same content -> zero re-upload!
        replay = ad.request_controlled_delivery(
            self.gcfg,
            source=str(src),
            drive_grant_id="review-grant",
            subpath="2026-11-29",
            idempotency_key="idem-cn-report-01",
            execute=True,
        )
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(replay["delivery_id"], did)
        self.assertEqual(self.fake_drive.copy_calls, 1)

        # Idempotency conflict with different content -> hard refuse!
        src2 = self.docs / "另一份研报.md"
        src2.write_text("# 改写内容\n", encoding="utf-8")
        with self.assertRaises(ad.GovernanceError) as ctx:
            ad.request_controlled_delivery(
                self.gcfg,
                source=str(src2),
                drive_grant_id="review-grant",
                subpath="2026-11-29",
                idempotency_key="idem-cn-report-01",
                execute=True,
            )
        self.assertEqual(ctx.exception.code, "IDEMPOTENCY_CONFLICT")

        # Pure read-only status check.
        st = ad.status_delivery(self.gcfg, did)
        self.assertEqual(st["status"], "VERIFIED_DELIVERED")
        self.assertEqual(st["grant_status"], "ACTIVE")
        self.assertFalse(st["active_process_alive"])

    def test_controlled_delivery_security_refusals(self) -> None:
        # 1. Missing grant -> DRIVE_GRANT_REQUIRED (never falls back to another grant)
        ok_src = self.outputs / "report.md"
        ok_src.write_text("clean report\n", encoding="utf-8")
        with self.assertRaises(ad.GovernanceError) as c1:
            ad.request_controlled_delivery(self.gcfg, source=str(ok_src), drive_grant_id=None)
        self.assertEqual(c1.exception.code, "DRIVE_GRANT_REQUIRED")

        # 2. Outside allowed source roots -> DELIVER_SOURCE_OUTSIDE_SCOPE
        outside = self.root / "outside.md"
        outside.write_text("outside\n", encoding="utf-8")
        with self.assertRaises(ad.GovernanceError) as c2:
            ad.request_controlled_delivery(self.gcfg, source=str(outside), drive_grant_id="review-grant")
        self.assertEqual(c2.exception.code, "DELIVER_SOURCE_OUTSIDE_SCOPE")

        # 3. Symlink inside allowed root -> refused
        sym = self.outputs / "link.md"
        sym.symlink_to(outside)
        with self.assertRaises(ad.GovernanceError):
            ad.request_controlled_delivery(self.gcfg, source=str(sym), drive_grant_id="review-grant")

        # 4. Canonical repo source -> CANONICAL_SOURCE_FORBIDDEN
        can_dir = self.outputs / "fake_canonical"
        can_dir.mkdir()
        can_file = can_dir / "README.md"
        can_file.write_text("repo\n", encoding="utf-8")
        can_cfg = ad.GovernanceConfig(
            governance_root=self.gov_root,
            outbox_root=self.outbox,
            controlled_source_roots=(self.outputs,),
            storage=self.ws_cfg,
            wc_describe_runner=lambda p: (
                {"code": "BLOCK_CANONICAL", "canonical_protected": True, "role": "canonical"}
                if str(p).startswith(str(can_dir))
                else {"code": "OUTSIDE_CONTROLLER_GOVERNANCE"}
            ),
        )
        with self.assertRaises(ad.GovernanceError) as c4:
            ad.request_controlled_delivery(can_cfg, source=str(can_file), drive_grant_id="review-grant")
        self.assertEqual(c4.exception.code, "CANONICAL_SOURCE_FORBIDDEN")

        # 5. Sensitive secret in file -> refused before upload
        sec_file = self.outputs / "leak.md"
        sec_file.write_text("-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE...\n", encoding="utf-8")
        with self.assertRaises(ad.GovernanceError) as c5:
            ad.request_controlled_delivery(self.gcfg, source=str(sec_file), drive_grant_id="review-grant", execute=True)
        self.assertEqual(c5.exception.code, "SENSITIVE_CONTENT_BLOCKED")
        self.assertEqual(self.fake_drive.copy_calls, 0)

    def test_controlled_delivery_strict_crs_awaits_host_execution_and_request_file(self) -> None:
        crs_outbox = self.root / "crs_outbox"
        crs_outbox.mkdir(mode=0o700)
        report = crs_outbox / "分析报告.md"
        report.write_text("# 分析\n", encoding="utf-8")
        req_json = crs_outbox / "req.json"
        req_json.write_text(
            json.dumps(
                {
                    "source": str(report),
                    "drive_grant_id": "review-grant",
                    "subpath": "crs-out",
                    "idempotency_key": "crs-req-01",
                }
            ),
            encoding="utf-8",
        )
        fake_crs = {
            "session_mode": "canonical-readonly",
            "session_id": "crs-sess-1",
            "task_id": None,
            "outbox_dir": str(crs_outbox),
        }
        with mock.patch.object(rw, "find_matching_ancestor_session", return_value=fake_crs):
            res = ad.request_controlled_delivery(self.gcfg, request_file=req_json, execute=True)
        self.assertEqual(res["status"], "REQUESTED_AWAITING_HOST_EXECUTION")
        self.assertEqual(res["execution_mode"], "awaiting_host_execution")
        self.assertEqual(self.fake_drive.copy_calls, 0)

        # Research Workspace session MUST be hard refused!
        fake_rws = {"session_mode": "research-workspace", "session_id": "rws-sess-1"}
        with (
            mock.patch.object(rw, "find_matching_ancestor_session", return_value=fake_rws),
            self.assertRaises(ad.GovernanceError) as ctx,
        ):
            ad.request_controlled_delivery(self.gcfg, source=str(report), drive_grant_id="review-grant")
        self.assertEqual(ctx.exception.code, "UNTRUSTED_CALLER_CONTEXT")

    def test_reconcile_remote_zero_reupload_honest_labels_and_sensitive_alert(self) -> None:
        clean_bytes = b"# Report 24\nIndependent audit clean text.\n"
        self.fake_drive.put_remote("fid_review_001", "24-Audit.md", clean_bytes, file_id="fid_r24_clean")
        res = ad.reconcile_remote_delivery(
            self.gcfg,
            drive_grant_id="review-grant",
            remote_path="24-Audit.md",
            remote_file_id="fid_r24_clean",
            delivery_channel="claude-native-gdrive-mcp",
            origin_client_id="claude",
            origin_session_id="88725a1a-test",
            origin_task_id="audit-task-24",
            expected_bytes=len(clean_bytes),
            expected_md5=hashlib.md5(clean_bytes).hexdigest(),
            expected_sha256=hashlib.sha256(clean_bytes).hexdigest(),
        )
        self.assertEqual(res["status"], "RECONCILED_EXTERNAL_READONLY")
        self.assertFalse(res["re_uploaded"])
        self.assertEqual(self.fake_drive.copy_calls, 0)
        rcpt = res["receipt"]
        self.assertEqual(rcpt["governance_compliance"], "EXTERNAL_UNMANAGED_CHANNEL")
        self.assertFalse(rcpt["pre_upload_checks"]["secret_scan"])
        self.assertFalse(rcpt["pre_upload_checks"]["claimed_retroactively"])
        self.assertEqual(rcpt["post_hoc_checks"]["post_hoc_secret_scan"], "CLEAN")

        # Replay deduplicates cleanly without creating a second record.
        rep = ad.reconcile_remote_delivery(
            self.gcfg,
            drive_grant_id="review-grant",
            remote_path="24-Audit.md",
            remote_file_id="fid_r24_clean",
            delivery_channel="claude-native-gdrive-mcp",
            origin_client_id="claude",
            origin_session_id="88725a1a-test",
            origin_task_id="audit-task-24",
        )
        self.assertTrue(rep["idempotent_replay"])
        self.assertEqual(rep["delivery_id"], res["delivery_id"])

        # Cannot execute a read-only reconciliation record!
        with self.assertRaises(ad.GovernanceError) as ce:
            ad.execute_delivery(self.gcfg, delivery_id=res["delivery_id"])
        self.assertEqual(ce.exception.code, "READONLY_RECONCILIATION_NOT_EXECUTABLE")

        # Sensitive remote content -> RECONCILED_EXTERNAL_SENSITIVE_ALERT
        leaky = b"BROKER_" + b"PASSWORD" + b"=synthetic_test_val_123\n"
        self.fake_drive.put_remote("fid_review_001", "leaky.md", leaky, file_id="fid_leaky")
        alert = ad.reconcile_remote_delivery(
            self.gcfg,
            drive_grant_id="review-grant",
            remote_path="leaky.md",
            remote_file_id="fid_leaky",
            delivery_channel="manual-rclone",
            origin_client_id="agy",
            origin_session_id="sess-leaky",
            origin_task_id="task-leaky",
        )
        self.assertEqual(alert["status"], "RECONCILED_EXTERNAL_SENSITIVE_ALERT")
        self.assertEqual(alert["receipt"]["post_hoc_checks"]["post_hoc_secret_scan"], "FINDINGS")

    def test_phase0_unlinked_policy_revocation_closure_and_quota_monotonicity(self) -> None:
        # Register drive-grant/v1 for gdrive:Org/SeriesA (fid_series_a)
        ad.register_drive_grant(
            self.gcfg,
            grant_id="series-a-grant",
            prefix="gdrive:Org/SeriesA",
            folder_id="fid_series_a",
            allowed_modes=["canonical-readonly", "managed-worktree", "research-workspace"],
            max_file_bytes=10 * 1024 * 1024,
            max_total_bytes=20 * 1024 * 1024,
        )
        jcfg = rj.JobStorageConfig(
            state_root=self.jobs_state,
            staging_root=self.jobs_stage,
            ws_config=self.ws_cfg,
            governance_root=self.gov_root,
            skip_caller_boundary_check_for_test=True,
        )
        in_dir = self.root / "inputs"
        in_dir.mkdir()
        (in_dir / "data.txt").write_text("ok\n", encoding="utf-8")

        # 1. Linked policy exceeding grant quota MUST fail registration!
        with self.assertRaises(rj.JobError) as cq:
            rj.register_policy(
                jcfg,
                {
                    "policy_id": "pol-over-quota",
                    "allowed_clients": ["agy"],
                    "local_inputs": [{"alias": "in", "path": str(in_dir), "kind": "dir"}],
                    "drive_parent_grant": {
                        "remote": "gdrive:",
                        "parent_prefix": "Org/SeriesA",
                        "parent_folder_id": "fid_series_a",
                        "allowed_subdir_pattern": r"^S1-[A-Za-z0-9_-]+$",
                        "drive_grant_id": "series-a-grant",
                        "governance_root": str(self.gov_root),
                        "max_file_bytes": 50 * 1024 * 1024,
                        "max_total_bytes": 100 * 1024 * 1024,
                    },
                },
            )
        self.assertEqual(cq.exception.code, "POLICY_EXCEEDS_GRANT_QUOTA")

        # 2. Legacy unlinked policy (drive_grant_id=null) targeting same fid_series_a
        pol_res = rj.register_policy(
            jcfg,
            {
                "policy_id": "pol-legacy-unlinked",
                "allowed_clients": ["agy"],
                "local_inputs": [{"alias": "in", "path": str(in_dir), "kind": "dir"}],
                "drive_parent_grant": {
                    "remote": "gdrive:",
                    "parent_prefix": "Org/SeriesA",
                    "parent_folder_id": "fid_series_a",
                    "allowed_subdir_pattern": r"^S1-[A-Za-z0-9_-]+$",
                    "drive_grant_id": None,
                },
            },
        )
        psha = pol_res["policy"]["policy_sha256"]

        # Active before revocation: _assert_job_policy_active passes!
        rj._assert_job_policy_active(jcfg, {"policy_id": "pol-legacy-unlinked", "policy_sha256": psha})

        # Revoke single-source drive-grant/v1 -> BOTH research_jobs AND research_workspace MUST refuse!
        ad.revoke_drive_grant(self.gcfg, "series-a-grant", reason="phase0 test revoke")
        with self.assertRaises(rj.JobError) as cj:
            rj._assert_job_policy_active(jcfg, {"policy_id": "pol-legacy-unlinked", "policy_sha256": psha})
        self.assertEqual(cj.exception.code, "DRIVE_GRANT_REVOKED")

        # Also test research_workspace._verify_drive_grant_authority_active directly!
        ws_dg = {
            "remote": "gdrive:",
            "allowed_prefix": "Org/SeriesA/S1-run1",
            "target_folder_id": "fid_child",
            "authority_ref": {
                "kind": "research-policy/v1",
                "policy_id": "pol-legacy-unlinked",
                "policy_sha256": psha,
                "jobs_state_root": str(self.jobs_state),
            },
        }
        with self.assertRaises(rw.WorkspaceError) as cw:
            rw._verify_drive_grant_authority_active(ws_dg, self.ws_cfg)
        self.assertEqual(cw.exception.code, "DRIVE_GRANT_REVOKED")

    def test_research_guard_canonical_admits_deliver_request_and_blocks_admin(self) -> None:
        can_root = self.root / "repo"
        can_root.mkdir()
        outbox = self.root / "crs_ob"
        outbox.mkdir(mode=0o700)
        rep = outbox / "分析报告.md"
        rep.write_text("ok\n", encoding="utf-8")
        fake_bin = self.root / "fake_home" / "bin"
        fake_bin.mkdir(parents=True)
        fake_as = fake_bin / "agent-session"
        fake_as.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_as.chmod(0o755)

        with mock.patch.object(Path, "home", return_value=self.root / "fake_home"):
            ok, err, rewritten = rg._validate_and_rewrite_canonical_command(
                f"agent-session deliver request --source {rep} --drive-grant-id review-grant --subpath 2026-11-29 --execute --json",
                canonical_root=can_root,
                base_dir=can_root,
                allowed_roots=(can_root, outbox),
                forbidden_roots=(),
            )
            self.assertTrue(ok, err)
            self.assertIsNotNone(rewritten)

            # Host-admin verbs MUST stay denied!
            for bad_cmd in (
                "agent-session deliver reconcile-remote --drive-grant-id review-grant",
                "agent-session deliver execute --delivery-id req-123",
                "agent-session grant register --grant-id x --prefix gdrive:X --folder-id f1",
                f"agent-session deliver request --source {rep} --drive-grant-prefix gdrive:X",
            ):
                ok_b, _err_b, _rw_b = rg._validate_and_rewrite_canonical_command(
                    bad_cmd,
                    canonical_root=can_root,
                    base_dir=can_root,
                    allowed_roots=(can_root, outbox),
                    forbidden_roots=(),
                )
                self.assertFalse(ok_b, bad_cmd)

    def test_doctor_composite_checks_detect_consumer_drift_and_coherence_gaps(self) -> None:
        fake_home = self.root / "doc_home"
        (fake_home / "bin").mkdir(parents=True)
        (fake_home / ".local" / "bin").mkdir(parents=True)
        wc_repo = self.root / "wc_repo"
        wc_repo.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(wc_repo)], check=True)
        subprocess.run(["git", "-C", str(wc_repo), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(wc_repo), "config", "user.name", "Test"], check=True)
        (wc_repo / "scripts").mkdir()
        (wc_repo / "scripts" / "controller-consumer").write_text("#!/usr/bin/env python3\n# v1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(wc_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(wc_repo), "commit", "-q", "-m", "v1"], check=True)
        c1 = subprocess.check_output(["git", "-C", str(wc_repo), "rev-parse", "HEAD"], text=True).strip()
        (wc_repo / "scripts" / "controller-consumer").write_text("#!/usr/bin/env python3\n# v2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(wc_repo), "commit", "-aq", "-m", "v2"], check=True)

        # Install all 8 consumers from v2 while active_commit is still v1 -> WARN core_consumer_commit_drift!
        v2_bytes = (wc_repo / "scripts" / "controller-consumer").read_bytes()
        for rel in wh.WC_CONSUMER_TARGETS:
            p = fake_home / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(v2_bytes)
            p.chmod(0o755)

        cs = wh.controller_consumer_state(
            {"active_commit": c1, "source_repo": str(wc_repo), "capability_versions": {}},
            home_dir=fake_home,
        )
        self.assertEqual(cs["status"], "WARN")
        self.assertEqual(cs["drift_kind"], "core_consumer_commit_drift")

        # Coherence check: the installed stub consumer answers no probe -> FAIL guard_probe_failed;
        # the ACTIVE policy without a Drive grant is still reported as legacy_unlinked.
        gdir = fake_home / ".local" / "state" / "agent-toolchain" / "governance" / "v1" / "grants"
        gdir.mkdir(parents=True)
        (gdir / "g1.json").write_text(
            json.dumps({"grant_id": "g1", "status": "ACTIVE", "grant": {"allowed_modes": ["canonical-readonly"]}}),
            encoding="utf-8",
        )
        pdir = fake_home / ".local" / "state" / "agent-toolchain" / "research-jobs" / "v1" / "policies"
        pdir.mkdir(parents=True)
        (pdir / "p1.json").write_text(
            json.dumps({"policy_id": "p1", "status": "ACTIVE", "drive_parent_grant": {"drive_grant_id": None}}),
            encoding="utf-8",
        )
        coh = wh.client_runtime_and_coherence_state(
            home_dir=fake_home,
            controller_consumers=cs,
            research_ws={"agy_hook": {"registered": True}},
            installed_at_version="1.4.2",
        )["guard_delivery_coherence"]
        self.assertEqual(coh["status"], "FAIL")
        self.assertTrue(any("guard_probe_failed" in e for e in coh["errors"]))
        self.assertIn("p1", coh["legacy_unlinked_policies"])
        self.assertFalse(coh["consumer_admits_deliver_request"])

    def test_cli_deliver_request_and_reconcile_parser(self) -> None:
        p = ag_sess.build_subcommand_parser()
        a1 = p.parse_args(
            [
                "deliver",
                "request",
                "--source",
                "/tmp/报告.md",
                "--drive-grant-id",
                "review-grant",
                "--subpath",
                "2026-11-29",
                "--execute",
                "--json",
            ]
        )
        self.assertEqual(a1.deliver_action, "request")
        self.assertTrue(a1.execute)
        a2 = p.parse_args(
            [
                "deliver",
                "reconcile-remote",
                "--drive-grant-id",
                "review-grant",
                "--remote-path",
                "24.md",
                "--remote-file-id",
                "fid1234",
                "--delivery-channel",
                "claude-native-gdrive-mcp",
                "--origin-client-id",
                "claude",
                "--origin-session-id",
                "s1",
                "--origin-task-id",
                "t1",
            ]
        )
        self.assertEqual(a2.deliver_action, "reconcile-remote")
        self.assertTrue(a2.post_hoc_remote_scan)


if __name__ == "__main__":
    unittest.main()
