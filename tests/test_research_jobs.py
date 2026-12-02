"""Unit and end-to-end tests for research-policy/v1, research-job/v1, streaming large files, public X.509 certs, and TLS intermediate CA."""

from __future__ import annotations

import argparse
import base64
from contextlib import suppress
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
from typing import Any
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_toolchain import artifact_delivery as ad
from agent_toolchain import research_egress as egress
from agent_toolchain import research_egress_client as egress_client
from agent_toolchain import research_guard as guard
from agent_toolchain import research_jobs as rj
from agent_toolchain import research_workspace as rw


def _generate_self_signed_cert_and_key(tmp_dir: Path, *, name: str = "pub", is_ca: bool = False) -> tuple[Path, Path]:
    cert = tmp_dir / f"{name}.pem"
    key = tmp_dir / f"{name}.key.pem"
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        str(key),
        "-out",
        str(cert),
        "-days",
        "1",
        "-nodes",
        "-subj",
        f"/CN={name}.test.example",
        "-addext",
        f"basicConstraints=critical,CA:{'TRUE' if is_ca else 'FALSE'}",
    ]
    subprocess.run(cmd, check=True, capture_output=True)
    return cert, key


def _find_two_system_trusted_ca_pems() -> tuple[bytes, bytes]:
    """Return raw PEM bytes of two distinct real OS-trusted CA certificates."""
    certs_dir = Path("/etc/ssl/certs")
    preferred = [certs_dir / "ISRG_Root_X1.pem", certs_dir / "Amazon_Root_CA_1.pem"]
    candidates = preferred + sorted(p for p in certs_dir.glob("*.pem") if p not in preferred)
    found: list[bytes] = []
    seen_sha: set[str] = set()
    for cand in candidates:
        if not cand.exists():
            continue
        raw = cand.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        if sha in seen_sha:
            continue
        bc = subprocess.run(
            ["openssl", "x509", "-noout", "-ext", "basicConstraints"],
            input=raw,
            capture_output=True,
            check=False,
        )
        if bc.returncode != 0 or b"CA:TRUE" not in bc.stdout:
            continue
        ver = subprocess.run(
            ["openssl", "verify"],
            input=raw,
            capture_output=True,
            check=False,
        )
        if ver.returncode == 0 and b": OK" in ver.stdout:
            seen_sha.add(sha)
            found.append(raw)
            if len(found) == 2:
                return found[0], found[1]
    raise RuntimeError("expected at least 2 OS-trusted CA certs in /etc/ssl/certs")


class FakeRcloneDrive:
    """In-memory fake rclone supporting mkdir, lsjson, backend copyid, and copy."""

    def __init__(
        self,
        *,
        parent_prefix: str = "Org/Track",
        parent_folder_id: str = "PARENT_ID_12345678",
        drive_files: dict[str, bytes] | None = None,
        fail_first_copy_after_n: int | None = None,
    ) -> None:
        self.parent_prefix = parent_prefix
        self.parent_folder_id = parent_folder_id
        self.drive_files = dict(drive_files or {})
        self.fail_first_copy_after_n = fail_first_copy_after_n
        self.copy_calls = 0
        self.dry_run_calls = 0
        self.folders: dict[str, str] = {}  # name -> folder_id
        self.uploaded: dict[str, dict[str, bytes]] = {}  # folder_id -> {rel_path: bytes}

    def __call__(self, args: list[str]) -> tuple[int, str, str]:
        if not args:
            return 2, "", "empty args"
        cmd = args[0]
        if cmd == "backend" and len(args) >= 5 and args[1] == "copyid":
            file_id, destination = args[args.index("--") + 1:]
            dest = Path(destination)
            if file_id not in self.drive_files:
                return 1, "", f"file_id not found: {file_id}"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(self.drive_files[file_id])
            return 0, "", ""

        if cmd == "lsjson":
            if "--dirs-only" in args:
                if "--drive-root-folder-id" not in args:
                    top_name = self.parent_prefix.split("/")[0]
                    return 0, json.dumps([{"Name": top_name, "IsDir": True, "ID": "TOP_ORG_ID_0001"}]), ""
                fid = args[args.index("--drive-root-folder-id") + 1]
                if fid == "TOP_ORG_ID_0001":
                    sub_name = self.parent_prefix.split("/")[1]
                    return 0, json.dumps([{"Name": sub_name, "IsDir": True, "ID": self.parent_folder_id}]), ""
                if fid == self.parent_folder_id:
                    rows = [{"Name": n, "IsDir": True, "ID": i} for n, i in sorted(self.folders.items())]
                    return 0, json.dumps(rows), ""
                return 0, "[]", ""
            if "--drive-root-folder-id" in args:
                fid = args[args.index("--drive-root-folder-id") + 1]
                # List uploaded files inside target folder.
                files = self.uploaded.get(fid, {})
                rows = []
                for rel, raw in sorted(files.items()):
                    rows.append(
                        {
                            "Path": rel,
                            "Name": Path(rel).name,
                            "IsDir": False,
                            "Size": len(raw),
                            "ID": f"FID_{hashlib.md5(rel.encode()).hexdigest()[:10]}",
                            "Hashes": {"md5": hashlib.md5(raw).hexdigest()},
                        }
                    )
                return 0, json.dumps(rows), ""
            return 0, "[]", ""

        if cmd == "mkdir":
            fid = args[args.index("--drive-root-folder-id") + 1]
            if fid != self.parent_folder_id:
                return 1, "", f"unexpected parent {fid}"
            subdir = args[-1].split(":", 1)[1].strip("/")
            if subdir not in self.folders:
                self.folders[subdir] = f"FOLDER_{len(self.folders)+1}_{hashlib.sha256(subdir.encode()).hexdigest()[:8]}"
                self.uploaded[self.folders[subdir]] = {}
            return 0, "", ""

        if cmd == "copy":
            fid = args[args.index("--drive-root-folder-id") + 1]
            dry = "--dry-run" in args
            src_dir = Path(args[-2])
            if dry:
                self.dry_run_calls += 1
                return 0, "", "dry-run ok"
            self.copy_calls += 1
            store = self.uploaded.setdefault(fid, {})
            staged = sorted(p for p in src_dir.rglob("*") if p.is_file())
            if self.fail_first_copy_after_n is not None and self.copy_calls == 1:
                for p in staged[: self.fail_first_copy_after_n]:
                    rel = p.relative_to(src_dir).as_posix()
                    store[rel] = p.read_bytes()
                return 1, "", "simulated network disconnect mid-upload"
            for p in staged:
                rel = p.relative_to(src_dir).as_posix()
                store.setdefault(rel, p.read_bytes())
            return 0, "", ""

        return 1, "", f"unsupported fake rclone cmd: {args}"


def _fake_wc_runner(args: list[str], allow_error: bool) -> tuple[int, dict]:
    action = args[args.index("--action") + 1] if "--action" in args else ""
    if action == "admit":
        return 0, {"decision": {"code": "ADMITTED", "request_ids": ["req-test-1"]}}
    if action in {"bind", "clear", "cancel"}:
        return 0, {"decision": {"code": "OK"}}
    if action == "inspect":
        return 0, {"decision": {"rows": []}}
    return 0, {"decision": {"code": "OK"}}


class PublicCertAndLargeFileTests(unittest.TestCase):
    def test_public_x509_pem_accepted_while_private_key_and_mixed_pem_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert, key = _generate_self_signed_cert_and_key(root)
            cert_bytes = cert.read_bytes()
            key_bytes = key.read_bytes()
            mixed_bytes = cert_bytes + b"\n" + key_bytes

            self.assertTrue(rw.is_valid_public_x509_pem_bytes(cert_bytes))
            self.assertFalse(rw.is_valid_public_x509_pem_bytes(key_bytes))
            self.assertFalse(rw.is_valid_public_x509_pem_bytes(mixed_bytes))
            self.assertFalse(rw.is_valid_public_x509_pem_bytes(b"not a certificate"))

            # Public cert ingests cleanly in readonly_dir; private key is hard-refused.
            in_ok = root / "in_ok"
            in_ok.mkdir()
            (in_ok / "ca_bundle.pem").write_bytes(cert_bytes)
            ro_out = root / "ro_ok"
            inputs, _sha = rw._materialize_readonly_inputs(
                ro_out,
                readonly_files=[],
                readonly_git_exports=[],
                readonly_dirs=[f"certs={in_ok}"],
                state_root=root / "state",
            )
            self.assertEqual(inputs[0]["public_x509_certificates"], ["ca_bundle.pem"])

            in_bad = root / "in_bad"
            in_bad.mkdir()
            (in_bad / "secret.pem").write_bytes(key_bytes)
            with self.assertRaises(rw.WorkspaceError) as ctx:
                rw._materialize_readonly_inputs(
                    root / "ro_bad",
                    readonly_files=[],
                    readonly_git_exports=[],
                    readonly_dirs=[f"bad={in_bad}"],
                    state_root=root / "state",
                )
            self.assertEqual(ctx.exception.code, "SENSITIVE_CONTENT_BLOCKED")

    def test_streaming_readonly_ingest_enforces_bounded_quota_and_cross_chunk_secret_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            in_dir = root / "inputs"
            in_dir.mkdir()
            # Build a 6 MiB benign file + test bounded quota acceptance & refusal.
            big = in_dir / "report.pdf"
            big.write_bytes(b"%PDF-1.4\n" + (b"0" * (6 * 1024 * 1024)))
            inputs, _sha = rw._materialize_readonly_inputs(
                root / "ro1",
                readonly_files=[],
                readonly_git_exports=[],
                readonly_dirs=[f"docs={in_dir}"],
                state_root=root / "state",
                max_file_bytes=8 * 1024 * 1024,
                max_total_bytes=16 * 1024 * 1024,
            )
            self.assertEqual(inputs[0]["file_count"], 1)

            with self.assertRaises(rw.WorkspaceError) as ctx_big:
                rw._materialize_readonly_inputs(
                    root / "ro2",
                    readonly_files=[],
                    readonly_git_exports=[],
                    readonly_dirs=[f"docs={in_dir}"],
                    state_root=root / "state",
                    max_file_bytes=4 * 1024 * 1024,
                    max_total_bytes=16 * 1024 * 1024,
                )
            self.assertEqual(ctx_big.exception.code, "READONLY_INPUT_TOO_LARGE")

            # Secret straddling exact 256 KiB chunk boundary MUST still be caught!
            in_sec = root / "in_sec"
            in_sec.mkdir()
            secret_file = in_sec / "boundary.txt"
            secret_marker = b"-----BEGIN RSA PRIVATE KEY-----\n"
            secret_file.write_bytes((b"A" * (262144 - 10)) + secret_marker + (b"B" * 100))
            with self.assertRaises(rw.WorkspaceError) as ctx_sec:
                rw._materialize_readonly_inputs(
                    root / "ro3",
                    readonly_files=[],
                    readonly_git_exports=[],
                    readonly_dirs=[f"sec={in_sec}"],
                    state_root=root / "state",
                )
            self.assertEqual(ctx_sec.exception.code, "SENSITIVE_CONTENT_BLOCKED")


class ResearchJobLifecycleTests(unittest.TestCase):
    def _make_configs(self, root: Path, fake_rclone: FakeRcloneDrive, launcher=None) -> rj.JobStorageConfig:
        ws_cfg = rw.StorageConfig(
            state_root=root / "ws-state",
            data_root=root / "ws-data",
            wc_runner=_fake_wc_runner,
            rclone_runner=fake_rclone,
            allow_nonroot_bwrap_for_test=False,
            skip_governed_wc_check_for_test=True,
        )
        return rj.JobStorageConfig(
            state_root=root / "jobs-state",
            staging_root=root / "jobs-staging",
            ws_config=ws_cfg,
            session_launcher=launcher,
            skip_caller_boundary_check_for_test=True,
        )

    def test_full_job_lifecycle_idempotency_revision_and_partial_delivery_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            input_root = root / "allowed_inputs"
            input_root.mkdir()
            (input_root / "notes.md").write_text("# Prior Evidence\n", encoding="utf-8")
            cert, _key = _generate_self_signed_cert_and_key(root)
            (input_root / "public_ca.pem").write_bytes(cert.read_bytes())

            fake_drive = FakeRcloneDrive(
                drive_files={"DRIVE_DOC_ID_1111": b"# Unified Spec v1.0\n"},
                fail_first_copy_after_n=1,  # Simulate partial multi-file upload failure on attempt 1!
            )

            launched_segments: list[int] = []

            def fake_launcher(*, workspace_id, job_id, segment_index, client_args, timeout_seconds):
                launched_segments.append(segment_index)
                ws_rec, *_ = rw.load_and_verify_workspace(cfg.ws_config, workspace_id, verify_readonly_snapshot=False)
                wdir = Path(ws_rec["work_dir"])
                dlv = wdir / "deliverables"
                dlv.mkdir(parents=True, exist_ok=True)
                if segment_index == 1:
                    (dlv / "part1.md").write_text("segment 1 complete\n", encoding="utf-8")
                    (wdir / ".job_checkpoint.json").write_text(
                        json.dumps({"needs_continuation": True, "completed_steps": [1], "next_step": 2}),
                        encoding="utf-8",
                    )
                else:
                    (dlv / "part2.md").write_text("segment 2 complete\n", encoding="utf-8")
                    (wdir / ".job_checkpoint.json").write_text(
                        json.dumps({"needs_continuation": False, "completed_steps": [1, 2]}),
                        encoding="utf-8",
                    )
                    (wdir / "JOB_RESULT.json").write_text(
                        json.dumps({"status": "COMPLETE", "summary": "all 2 parts done", "deliverables_dir": "deliverables"}),
                        encoding="utf-8",
                    )
                return 0, json.dumps({"status": "SUCCESS", "conversation_id": f"conv-{segment_index}"}), ""

            cfg = self._make_configs(root, fake_drive, launcher=fake_launcher)

            pol_res = rj.register_policy(
                cfg,
                {
                    "policy_id": "test-research-policy",
                    "allowed_clients": ["agy"],
                    "allowed_input_roots": [str(input_root)],
                    "allowed_drive_file_ids": ["DRIVE_DOC_ID_1111"],
                    "allowed_domains": ["www.cninfo.com.cn"],
                    "drive_parent_grant": {
                        "remote": "gdrive:",
                        "parent_prefix": "Org/Track",
                        "parent_folder_id": "PARENT_ID_12345678",
                        "allowed_subdir_pattern": r"^TASK-R1(?:-[A-Za-z0-9._-]+)?$",
                        "max_file_bytes": 64 * 1024 * 1024,
                        "max_total_bytes": 128 * 1024 * 1024,
                    },
                    "quotas": {
                        "readonly_max_file_bytes": 64 * 1024 * 1024,
                        "readonly_max_total_bytes": 128 * 1024 * 1024,
                        "egress_max_response_bytes": 64 * 1024 * 1024,
                        "max_segments": 3,
                        "max_retries": 2,
                    },
                },
            )
            self.assertTrue(pol_res["ok"])

            req = {
                "task_id": "task-r1",
                "policy_id": "test-research-policy",
                "idempotency_key": "task-r1-run",
                "network_profile": "offline",
                "local_inputs": [{"alias": "prior", "path": str(input_root), "kind": "dir", "required": True}],
                "drive_inputs": [
                    {
                        "alias": "specs",
                        "file_id": "DRIVE_DOC_ID_1111",
                        "filename": "spec.md",
                        "export_formats": "md",
                        "required": True,
                    }
                ],
                "drive_delivery": {"subdir_name": "TASK-R1", "source": "deliverables"},
                "preflight": {"python_imports": ["json"], "cli_tools": ["python3"]},
                "prompt": {"title": "Task R1", "brief_markdown": "Do the full analysis.", "deliverables_dir": "deliverables"},
            }

            sub1 = rj.submit_job(cfg, req)
            self.assertFalse(sub1["idempotent_reused"])
            jid1 = sub1["job"]["job_id"]

            # Duplicate identical submission MUST return the exact same job_id!
            sub2 = rj.submit_job(cfg, req)
            self.assertTrue(sub2["idempotent_reused"])
            self.assertEqual(sub2["job"]["job_id"], jid1)

            # Changed contract with same idempotency_key MUST create revision 2 without mutating rev 1!
            req_v2 = {**req, "prompt": {**req["prompt"], "brief_markdown": "Updated brief v2."}}
            sub3 = rj.submit_job(cfg, req_v2)
            self.assertFalse(sub3["idempotent_reused"])
            self.assertEqual(sub3["job"]["revision"], 2)
            jid2 = sub3["job"]["job_id"]
            self.assertNotEqual(jid2, jid1)

            # Superseded rev 1 MUST fail closed with JOB_SUPERSEDED!
            with self.assertRaises(rj.JobError) as e_sup:
                rj.run_job(cfg, jid1)
            self.assertEqual(e_sup.exception.code, "JOB_SUPERSEDED")

            # Run latest rev 2 end-to-end: prepare -> independent Drive mkdir -> preflight -> 2 bounded segments -> partial delivery recovery -> VERIFIED_DELIVERED!
            run_res = rj.run_job(cfg, jid2)
            job = run_res["job"]
            self.assertEqual(job["state"], "VERIFIED_DELIVERED")
            self.assertEqual(launched_segments, [1, 2])
            self.assertEqual(fake_drive.copy_calls, 2)  # Attempt 1 partial -> attempt 2 reconciled & uploaded remaining file!
            self.assertEqual(job["research_outcome"], "COMPLETE")
            self.assertEqual(job["delivery_status"], "VERIFIED_DELIVERED")
            self.assertEqual(len(job["delivery_receipt"]["verified_files"]), 2)
            self.assertTrue(all(v == 0 for v in job["human_intervention_counters"].values()))

            # Policy refusal checks: unauthorized domain, unauthorized Drive ID, unauthorized subdir, forbidden client.
            bad_dom = {**req, "network_profile": "public-data", "allowed_domains": ["evil.example.com"]}
            with self.assertRaises(rj.JobError) as e_dom:
                rj.submit_job(cfg, bad_dom)
            self.assertEqual(e_dom.exception.code, "POLICY_DOMAIN_DENIED")

            bad_dest = {**req, "drive_delivery": {"subdir_name": "OTHER-FOLDER", "source": "deliverables"}}
            with self.assertRaises(rj.JobError) as e_dst:
                rj.submit_job(cfg, bad_dest)
            self.assertEqual(e_dst.exception.code, "POLICY_DRIVE_DEST_DENIED")

            bad_client = {**req, "client_id": "qoder-cn"}
            with self.assertRaises(rj.JobError) as e_cli:
                rj.submit_job(cfg, bad_client)
            self.assertEqual(e_cli.exception.code, "POLICY_CLIENT_DENIED")

    def test_recover_refuses_live_orchestrator_and_reconciles_dead_orchestrator(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_drive = FakeRcloneDrive()
            cfg = self._make_configs(root, fake_drive)
            rj.register_policy(
                cfg,
                {
                    "policy_id": "rec-policy",
                    "allowed_clients": ["agy"],
                    "allowed_input_roots": [],
                    "allowed_drive_file_ids": [],
                    "allowed_domains": [],
                },
            )
            sub = rj.submit_job(
                cfg,
                {
                    "task_id": "rec-task",
                    "policy_id": "rec-policy",
                    "network_profile": "offline",
                    "prompt": {"title": "Rec", "brief_markdown": "Recover test."},
                },
            )
            jid = sub["job"]["job_id"]
            rec, key, mpath, _ap, lpath = rj._load_and_verify_job(cfg, jid)
            # Simulate LIVE orchestrator (current process!) -> recover & run MUST fail closed!
            with rw._file_lock(lpath):
                rec["active_orchestrator"] = rw.current_process_identity()
                rec["state"] = "PREPARING"
                rj._sign_and_write_job(mpath, rec, key)
            with self.assertRaises(rj.JobError) as e_live:
                rj.recover_job(cfg, jid)
            self.assertEqual(e_live.exception.code, "JOB_ACTIVE_PROCESS_ALIVE")

            # Simulate DEAD orchestrator -> recover reconciles cleanly without privilege escalation!
            with rw._file_lock(lpath):
                rec, key, mpath, _ap, _lp = rj._load_and_verify_job(cfg, jid)
                rec["active_orchestrator"] = {
                    "pid": 999999,
                    "boot_id": "dead-boot-id",
                    "start_ticks": 1,
                }
                rj._sign_and_write_job(mpath, rec, key)
            rec_res = rj.recover_job(cfg, jid)
            self.assertTrue(rec_res["ok"])
            self.assertEqual(rec_res["job"]["state"], "SUBMITTED")
            self.assertIsNone(rec_res["job"]["active_orchestrator"])

    def test_canonical_readonly_guard_admits_only_closed_research_job_calls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = root / "home"
            rw_bin = fake_home / ".local/bin/research-workspace"
            rw_bin.parent.mkdir(parents=True)
            rw_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            rw_bin.chmod(0o755)
            old_home = os.environ.get("HOME")
            old_path = os.environ.get("PATH", "")
            os.environ["HOME"] = str(fake_home)
            os.environ["PATH"] = f"{rw_bin.parent}:{old_path}"
            try:
                ok, reason, rewritten = guard._validate_and_rewrite_canonical_command(
                    "research-workspace job status --job-id rj-test-1 --json",
                    canonical_root=root,
                    base_dir=root,
                    allowed_roots=(root,),
                    forbidden_roots=(),
                )
                self.assertTrue(ok, reason)
                self.assertIn("job status --job-id rj-test-1 --json", rewritten or "")

                bad_ok, _bad_reason, _ = guard._validate_and_rewrite_canonical_command(
                    "research-workspace policy register --policy-file /tmp/p.json",
                    canonical_root=root,
                    base_dir=root,
                    allowed_roots=(root,),
                    forbidden_roots=(),
                )
                self.assertFalse(bad_ok)
            finally:
                if old_home is not None:
                    os.environ["HOME"] = old_home
                os.environ["PATH"] = old_path

    def test_streaming_egress_download_and_cli_b64_submit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert, key = _generate_self_signed_cert_and_key(root)
            payload_bytes = b"%PDF-1.4\n" + (b"X" * (2 * 1024 * 1024))
            expected_sha = hashlib.sha256(payload_bytes).hexdigest()

            class _Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/pdf")
                    self.send_header("Content-Length", str(len(payload_bytes)))
                    self.end_headers()
                    with suppress(BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                        self.wfile.write(payload_bytes)

                def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                    return

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
            srv.socket = srv_ctx.wrap_socket(srv.socket, server_side=True)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                client_ctx = ssl.create_default_context(cafile=str(cert))
                client_ctx.check_hostname = False
                sock_path = root / "egress.sock"
                with egress.EphemeralEgressProxy(
                    sock_path,
                    allowed_domains=("test.example",),
                    max_bytes=8 * 1024 * 1024,
                    resolver=lambda host, p, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
                    connector=lambda addr, timeout: socket.create_connection(("127.0.0.1", port), timeout=timeout),
                    ssl_context=client_ctx,
                ):
                    dest = root / "streamed.pdf"
                    meta = egress_client.download_file(
                        "https://test.example/report.pdf",
                        dest,
                        socket_path=str(sock_path),
                        stream=True,
                    )
                    self.assertTrue(meta["ok"])
                    self.assertTrue(meta["streamed"])
                    self.assertEqual(meta["bytes"], len(payload_bytes))
                    self.assertEqual(meta["sha256"], expected_sha)
                    self.assertEqual(hashlib.sha256(dest.read_bytes()).hexdigest(), expected_sha)

                    # Exceeding max_bytes fails closed and leaves no partial file!
                    dest_too_big = root / "too_big.pdf"
                    with self.assertRaises(egress_client.EgressFetchError) as ctx_err:
                        egress_client.download_file(
                            "https://test.example/report.pdf",
                            dest_too_big,
                            socket_path=str(sock_path),
                            max_bytes=1024,
                            stream=True,
                        )
                    self.assertEqual(ctx_err.exception.code, "EGRESS_RESPONSE_TOO_LARGE")
                    self.assertFalse(dest_too_big.exists())
            finally:
                srv.shutdown()
                srv.server_close()

            # Verify --request-b64 CLI request loader.
            b64_req = base64.b64encode(json.dumps({"task_id": "t-b64"}).encode("utf-8")).decode("ascii")
            self.assertEqual(rj._load_request_payload(None, b64_req), {"task_id": "t-b64"})

    def test_file_loader_drive_collision_suffix_and_audit_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pol_file = root / "pol.json"
            pol_file.write_text(
                json.dumps(
                    {
                        "policy_id": "cli-file-policy",
                        "allowed_clients": ["agy"],
                        "allowed_input_roots": [],
                        "allowed_drive_file_ids": [],
                        "allowed_domains": [],
                        "drive_parent_grant": {
                            "remote": "gdrive:",
                            "parent_prefix": "Org/Track",
                            "parent_folder_id": "PARENT_ID_12345678",
                            "allowed_subdir_pattern": r"^TASK-COL(?:-[A-Za-z0-9._-]+)?$",
                        },
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(pol_file, 0o644)
            req_file = root / "req.json"
            req_file.write_text(
                json.dumps(
                    {
                        "task_id": "task-col",
                        "policy_id": "cli-file-policy",
                        "network_profile": "offline",
                        "drive_delivery": {"subdir_name": "TASK-COL", "source": "deliverables"},
                        "prompt": {"title": "Collision Test", "brief_markdown": "Verify collision safety."},
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(req_file, 0o644)

            fake_drive = FakeRcloneDrive()
            # Pre-seed an existing folder named TASK-COL so job must create TASK-COL-<suffix> instead of colliding!
            fake_drive.folders["TASK-COL"] = "EXISTING_FOLDER_ID_9999"
            fake_drive.uploaded["EXISTING_FOLDER_ID_9999"] = {"keep.md": b"untouched"}
            cfg = self._make_configs(root, fake_drive)

            loaded_pol = rj._read_user_json_file(str(pol_file), flag_name="--policy-file", error_code="INVALID_POLICY")
            pol = rj.register_policy(cfg, loaded_pol)["policy"]
            loaded_req = rj._load_request_payload(str(req_file), None)
            sub = rj.submit_job(cfg, loaded_req)
            jid = sub["job"]["job_id"]

            # Creating independent folder MUST choose TASK-COL-<hex> and leave EXISTING_FOLDER_ID_9999 untouched.
            target = rj._create_independent_drive_folder(cfg, pol, "TASK-COL", jid, cfg.ws_config)
            self.assertTrue(target["subdir_name"].startswith("TASK-COL-"))
            self.assertNotEqual(target["target_folder_id"], "EXISTING_FOLDER_ID_9999")
            self.assertEqual(fake_drive.uploaded["EXISTING_FOLDER_ID_9999"], {"keep.md": b"untouched"})
            self.assertTrue((cfg.state_root / "policies" / "drive-parent-PARENT_ID_12345678.lock").exists())

            # Tampering with job audit.jsonl MUST fail closed with JOB_AUDIT_TAMPERED!
            _jd, _mp, apath, _lp = rj._job_paths(cfg.state_root, jid)
            orig_audit = apath.read_text(encoding="utf-8")
            try:
                apath.write_text(orig_audit.replace("job_submitted", "job_forged"), encoding="utf-8")
                os.chmod(apath, 0o600)
                with self.assertRaises(rj.JobError) as ctx_aud:
                    rj._load_and_verify_job(cfg, jid)
                self.assertEqual(ctx_aud.exception.code, "JOB_AUDIT_TAMPERED")
            finally:
                apath.write_text(orig_audit, encoding="utf-8")
                os.chmod(apath, 0o600)


class HardeningAndContractConsistencyTests(unittest.TestCase):
    def _make_configs(
        self,
        root: Path,
        fake_rclone: FakeRcloneDrive | None = None,
        launcher=None,
        *,
        skip_caller_check: bool = True,
    ) -> rj.JobStorageConfig:
        rclone_fn = fake_rclone if fake_rclone is not None else FakeRcloneDrive()
        ws_cfg = rw.StorageConfig(
            state_root=root / "ws-state",
            data_root=root / "ws-data",
            wc_runner=_fake_wc_runner,
            rclone_runner=rclone_fn,
            allow_nonroot_bwrap_for_test=False,
            skip_governed_wc_check_for_test=True,
        )
        return rj.JobStorageConfig(
            state_root=root / "jobs-state",
            staging_root=root / "jobs-staging",
            ws_config=ws_cfg,
            session_launcher=launcher,
            skip_caller_boundary_check_for_test=skip_caller_check,
        )

    def test_blocker1_detached_supervisor_clears_crs_settings_lineage_and_enforces_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_log = root / "child.out.log"
            err_log = root / "child.err.log"
            probe_json = root / "grandchild_probe.json"
            fake_crs_settings = str(root / "crs-settings-test-blocker1.json")

            grandchild_script = root / "grandchild_probe.py"
            grandchild_script.write_text(
                "import json, os, pathlib, sys\n"
                f"sys.path.insert(0, {str(SRC)!r})\n"
                "from agent_toolchain import research_workspace as rw\n"
                "lineage = rw.collect_ancestor_lineage()\n"
                f"anc, sid, norm_arg = rw._detect_research_session_indicator(lineage, pathlib.Path({str(root)!r}))\n"
                "markers = [tok for row in lineage for tok in row['cmdline'] if 'crs-settings-' in tok or 'rws-settings-' in tok]\n"
                "pids = [int(row['pid']) for row in lineage]\n"
                f"pathlib.Path({str(probe_json)!r}).write_text(json.dumps({{'markers': markers, 'indicated_sid': sid, 'indicated_arg': norm_arg, 'pids': pids, 'ppid': os.getppid()}}))\n",
                encoding="utf-8",
            )
            outer_code = (
                "import json, os, pathlib, sys\n"
                f"sys.path.insert(0, {str(SRC)!r})\n"
                "from agent_toolchain import research_jobs as rj, research_workspace as rw\n"
                "outer_lineage = rw.collect_ancestor_lineage()\n"
                f"_oanc, outer_sid, _oarg = rw._detect_research_session_indicator(outer_lineage, pathlib.Path({str(root)!r}))\n"
                "outer_markers = [tok for row in outer_lineage for tok in row['cmdline'] if 'crs-settings-' in tok]\n"
                "rc = rj._spawn_detached_supervised_command(\n"
                f"    [sys.executable, {str(grandchild_script)!r}],\n"
                "    env=dict(os.environ),\n"
                f"    stdout_path=pathlib.Path({str(out_log)!r}),\n"
                f"    stderr_path=pathlib.Path({str(err_log)!r}),\n"
                "    timeout_seconds=15.0,\n"
                ")\n"
                "print(json.dumps({'outer_pid': os.getpid(), 'outer_sid': outer_sid, 'outer_markers': outer_markers, 'rc': rc}))\n"
            )
            proc = subprocess.run(
                [sys.executable, "-c", outer_code, "--settings", fake_crs_settings],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            outer_obs = json.loads(proc.stdout.strip())
            self.assertEqual(outer_obs["rc"], 0, err_log.read_text(encoding="utf-8", errors="replace"))
            self.assertEqual(outer_obs["outer_sid"], "test-blocker1")
            self.assertTrue(
                any("crs-settings-test-blocker1.json" in m for m in outer_obs["outer_markers"]),
                outer_obs,
            )
            gc_obs = json.loads(probe_json.read_text(encoding="utf-8"))
            self.assertEqual(gc_obs["markers"], [], f"grandchild inherited guarded markers: {gc_obs}")
            self.assertIsNone(gc_obs["indicated_sid"])
            self.assertIsNone(gc_obs["indicated_arg"])
            self.assertNotIn(outer_obs["outer_pid"], gc_obs["pids"])
            self.assertEqual(stat.S_IMODE(out_log.lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(err_log.lstat().st_mode), 0o600)

            # Timeout enforcement kills detached process group cleanly.
            t_out = root / "timeout.out.log"
            t_err = root / "timeout.err.log"
            rc_to = rj._spawn_detached_supervised_command(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                env=dict(os.environ),
                stdout_path=t_out,
                stderr_path=t_err,
                timeout_seconds=1.0,
            )
            self.assertNotEqual(rc_to, 0)

            # Interrupting parent mid-run MUST terminate detached supervisor process group (no orphan!).
            child_pid_file = root / "orphan_check.pid"
            orig_select = rj.select.select
            select_calls = [0]

            def _interrupt_after_pid(rlist, wlist, xlist, timeout=None):
                select_calls[0] += 1
                if select_calls[0] == 1:
                    return orig_select(rlist, wlist, xlist, timeout)
                # Wait briefly until grandchild writes its PID file, then interrupt.
                deadline_p = rj.time.monotonic() + 3.0
                while not child_pid_file.exists() and rj.time.monotonic() < deadline_p:
                    rj.time.sleep(0.02)
                raise KeyboardInterrupt("simulated parent interrupt")

            with (
                mock.patch.object(rj.select, "select", side_effect=_interrupt_after_pid),
                self.assertRaises(KeyboardInterrupt),
            ):
                rj._spawn_detached_supervised_command(
                    [
                        sys.executable,
                        "-c",
                        f"import os, pathlib, time; pathlib.Path({str(child_pid_file)!r}).write_text(str(os.getpid())); time.sleep(30)",
                    ],
                    env=dict(os.environ),
                    stdout_path=root / "int.out.log",
                    stderr_path=root / "int.err.log",
                    timeout_seconds=30.0,
                )
            self.assertTrue(child_pid_file.exists())
            orphan_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
            # Detached process group must already be dead after finally cleanup!
            alive_after = True
            for _ in range(20):
                try:
                    os.kill(orphan_pid, 0)
                    rj.time.sleep(0.05)
                except ProcessLookupError:
                    alive_after = False
                    break
            self.assertFalse(alive_after, f"detached child pid={orphan_pid} survived parent interrupt")

    def test_blocker2_multi_cert_pem_smuggling_sealed_ca_and_midflight_tamper_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os_ca_1_bytes, os_ca_2_bytes = _find_two_system_trusted_ca_pems()
            leaf_cert, leaf_key = _generate_self_signed_cert_and_key(root, name="leaf", is_ca=False)
            untrusted_ca, _ukey = _generate_self_signed_cert_and_key(root, name="untrusted-ca", is_ca=True)

            # 1. Multi-cert PEM smuggling MUST fail closed!
            smuggle_leaf = root / "smuggle_leaf.pem"
            smuggle_leaf.write_bytes(os_ca_1_bytes + b"\n" + leaf_cert.read_bytes())
            os.chmod(smuggle_leaf, 0o644)
            with self.assertRaises(rw.WorkspaceError) as e_leaf:
                rw.validate_trusted_tls_ca_file(smuggle_leaf)
            self.assertEqual(e_leaf.exception.code, "INVALID_TLS_CA")

            smuggle_untrusted_ca = root / "smuggle_untrusted_ca.pem"
            smuggle_untrusted_ca.write_bytes(os_ca_1_bytes + b"\n" + untrusted_ca.read_bytes())
            os.chmod(smuggle_untrusted_ca, 0o644)
            with self.assertRaises(rw.WorkspaceError) as e_uca:
                rw.validate_trusted_tls_ca_file(smuggle_untrusted_ca)
            self.assertEqual(e_uca.exception.code, "INVALID_TLS_CA")

            smuggle_key = root / "smuggle_key.pem"
            smuggle_key.write_bytes(os_ca_1_bytes + b"\n" + leaf_key.read_bytes())
            os.chmod(smuggle_key, 0o644)
            with self.assertRaises(rw.WorkspaceError) as e_key:
                rw.validate_trusted_tls_ca_file(smuggle_key)
            self.assertEqual(e_key.exception.code, "SENSITIVE_CONTENT_BLOCKED")

            comment_ca = root / "comment_ca.pem"
            comment_ca.write_bytes(b"# comment line\n" + os_ca_1_bytes)
            os.chmod(comment_ca, 0o644)
            with self.assertRaises(rw.WorkspaceError) as e_cmt:
                rw.validate_trusted_tls_ca_file(comment_ca)
            self.assertEqual(e_cmt.exception.code, "SENSITIVE_CONTENT_BLOCKED")

            world_writable_ca = root / "world_writable_ca.pem"
            world_writable_ca.write_bytes(os_ca_1_bytes)
            os.chmod(world_writable_ca, 0o666)
            with self.assertRaises(rw.WorkspaceError) as e_ww:
                rw.validate_trusted_tls_ca_file(world_writable_ca)
            self.assertEqual(e_ww.exception.code, "INVALID_TLS_CA")

            # 2. CRLF + blank-line valid OS-trusted CA seals cleanly to 0400 under trusted-ca/ with normalized sha256!
            crlf_ca = root / "valid_crlf_ca.pem"
            crlf_ca.write_bytes(b"\r\n" + os_ca_1_bytes.replace(b"\n", b"\r\n") + b"\r\n\r\n")
            os.chmod(crlf_ca, 0o644)

            cfg = self._make_configs(root)
            pol_res = rj.register_policy(
                cfg,
                {
                    "policy_id": "ca-sealed-policy",
                    "allowed_clients": ["agy"],
                    "allowed_domains": ["example.com"],
                    "trusted_tls_ca_paths": [str(crlf_ca)],
                },
            )
            ca_entries = pol_res["policy"]["trusted_tls_ca_files"]
            self.assertEqual(len(ca_entries), 1)
            sealed_path = Path(ca_entries[0]["path"])
            self.assertEqual(sealed_path.parent, (cfg.state_root / "trusted-ca").resolve())
            self.assertEqual(stat.S_IMODE(sealed_path.lstat().st_mode), 0o400)
            self.assertEqual(sealed_path.lstat().st_nlink, 1)
            # Deleting original CA file leaves sealed copy intact & verifiable with exact pinned digest.
            crlf_ca.unlink()
            live_sealed = rw.validate_trusted_tls_ca_file(sealed_path)
            self.assertEqual(live_sealed["sha256"], ca_entries[0]["sha256"])

            # 3. Mid-flight sealed CA digest tamper refusal in BOTH run_job AND execute_in_workspace!
            sub = rj.submit_job(
                cfg,
                {
                    "task_id": "task-ca-tamper",
                    "policy_id": "ca-sealed-policy",
                    "network_profile": "public-data",
                    "allowed_domains": ["example.com"],
                    "prompt": {"title": "CA Tamper", "brief_markdown": "Verify sealed CA digest."},
                },
            )
            jid = sub["job"]["job_id"]
            os.chmod(sealed_path, 0o600)
            sealed_path.write_bytes(os_ca_2_bytes)
            os.chmod(sealed_path, 0o400)
            with self.assertRaises(rj.JobError) as e_j_tamp:
                rj.run_job(cfg, jid)
            self.assertEqual(e_j_tamp.exception.code, "TLS_CA_TAMPERED")

            # Also verify direct workspace execute_in_workspace catches mid-flight CA digest tamper!
            ws_ca = root / "ws_ca.pem"
            ws_ca.write_bytes(os_ca_1_bytes)
            os.chmod(ws_ca, 0o644)
            reg_ws = rw.register_workspace(
                config=cfg.ws_config,
                workspace_id="rws-ca-tamper",
                network_profile="public-data",
                allow_domains=["example.com"],
                trusted_tls_ca_paths=[str(ws_ca)],
            )
            self.assertEqual(len(reg_ws["workspace"]["grant"]["trusted_tls_ca_files"]), 1)
            ws_ca.write_bytes(os_ca_2_bytes)
            with self.assertRaises(rw.WorkspaceError) as e_ws_tamp:
                rw.execute_in_workspace(
                    cfg.ws_config,
                    "rws-ca-tamper",
                    ["python3", "-c", "print('ok')"],
                    session_id="sess-ca-1",
                    run_id="run-ca-1",
                )
            self.assertEqual(e_ws_tamp.exception.code, "TLS_CA_TAMPERED")

    def test_high3_and_low17_canonical_guard_request_file_scoping_and_strict_b64(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = root / "home"
            rw_bin = fake_home / ".local" / "bin" / "research-workspace"
            rw_bin.parent.mkdir(parents=True)
            rw_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            rw_bin.chmod(0o755)

            allowed_dir = root / "allowed"
            allowed_dir.mkdir()
            outside_dir = root / "outside"
            outside_dir.mkdir()
            good_req = allowed_dir / "req.json"
            good_req.write_text('{"task_id": "ok"}\n', encoding="utf-8")
            sym_req = allowed_dir / "sym.json"
            sym_req.symlink_to(good_req)
            out_req = outside_dir / "evil.json"
            out_req.write_text('{"task_id": "evil"}\n', encoding="utf-8")

            with mock.patch.dict(os.environ, {"HOME": str(fake_home), "PATH": f"{rw_bin.parent}:{os.environ.get('PATH', '')}"}):
                ok_good, reason_good, _ = guard._validate_and_rewrite_canonical_command(
                    f"research-workspace job submit --request-file {good_req} --json",
                    canonical_root=allowed_dir,
                    base_dir=allowed_dir,
                    allowed_roots=(allowed_dir,),
                    forbidden_roots=(),
                )
                self.assertTrue(ok_good, reason_good)

                # HIGH-3: --request-file outside allowed_roots or symlinked MUST be refused!
                ok_out, _, _ = guard._validate_and_rewrite_canonical_command(
                    f"research-workspace job submit --request-file {out_req} --json",
                    canonical_root=allowed_dir,
                    base_dir=allowed_dir,
                    allowed_roots=(allowed_dir,),
                    forbidden_roots=(),
                )
                self.assertFalse(ok_out)

                ok_sym, _, _ = guard._validate_and_rewrite_canonical_command(
                    f"research-workspace job submit --request-file {sym_req} --json",
                    canonical_root=allowed_dir,
                    base_dir=allowed_dir,
                    allowed_roots=(allowed_dir,),
                    forbidden_roots=(),
                )
                self.assertFalse(ok_sym)

                # LOW-17: URL-safe base64 chars '_' and '-' rejected while standard base64 accepted!
                std_b64 = base64.b64encode(b'{"task_id":"t1"}').decode("ascii")
                ok_std, reason_std, _ = guard._validate_and_rewrite_canonical_command(
                    f"research-workspace job submit --request-b64 {std_b64} --json",
                    canonical_root=allowed_dir,
                    base_dir=allowed_dir,
                    allowed_roots=(allowed_dir,),
                    forbidden_roots=(),
                )
                self.assertTrue(ok_std, reason_std)

                for bad_b64 in ("eyJ_aCI6MX0=", "eyJ-aCI6MX0="):
                    ok_bad, _, _ = guard._validate_and_rewrite_canonical_command(
                        f"research-workspace job submit --request-b64 {bad_b64} --json",
                        canonical_root=allowed_dir,
                        base_dir=allowed_dir,
                        allowed_roots=(allowed_dir,),
                        forbidden_roots=(),
                    )
                    self.assertFalse(ok_bad, f"expected URL-safe b64 {bad_b64!r} to be refused")

    def test_high4_policy_refuses_config_and_sensitive_ancestors_in_allowed_input_roots(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = root / "fakehome"
            for sub in (".config/rclone", ".local/state/agent-toolchain", ".gemini/config", "data/project"):
                (fake_home / sub).mkdir(parents=True)
            cfg = self._make_configs(root)

            with mock.patch.dict(os.environ, {"HOME": str(fake_home)}):
                for bad_root in (
                    fake_home / ".config",
                    fake_home / ".local",
                    fake_home / ".local" / "state",
                    fake_home / ".gemini",
                    fake_home,
                ):
                    with self.subTest(bad_root=str(bad_root)), self.assertRaises(rj.JobError) as ctx:
                        rj.register_policy(
                            cfg,
                            {
                                "policy_id": f"bad-root-{secrets.token_hex(3)}",
                                "allowed_clients": ["agy"],
                                "allowed_input_roots": [str(bad_root)],
                            },
                        )
                    self.assertEqual(ctx.exception.code, "INVALID_POLICY")

                ok_res = rj.register_policy(
                    cfg,
                    {
                        "policy_id": "good-data-root",
                        "allowed_clients": ["agy"],
                        "allowed_input_roots": [str(fake_home / "data" / "project")],
                    },
                )
                self.assertTrue(ok_res["ok"])

    def test_high5_strict_int_policy_immutability_and_remote_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = self._make_configs(root)

            # bool (True) rejected for integer quota fields in policy!
            for bad_pol in (
                {"policy_id": "bool-seg", "allowed_clients": ["agy"], "quotas": {"max_segments": True}},
                {"policy_id": "bool-ret", "allowed_clients": ["agy"], "quotas": {"max_retries": False}},
                {
                    "policy_id": "bool-dlv",
                    "allowed_clients": ["agy"],
                    "drive_parent_grant": {
                        "remote": "gdrive:",
                        "parent_prefix": "Org/Track",
                        "parent_folder_id": "PARENT_ID_12345678",
                        "allowed_subdir_pattern": r"^T1$",
                        "max_file_bytes": True,
                    },
                },
            ):
                with self.subTest(pid=bad_pol["policy_id"]), self.assertRaises(rj.JobError) as ctx:
                    rj.register_policy(cfg, bad_pol)
                self.assertEqual(ctx.exception.code, "INVALID_POLICY")

            # Invalid remote refused!
            for bad_remote in ("gdrive", "-bad:", "bad remote:", ":gdrive:"):
                with self.subTest(remote=bad_remote), self.assertRaises(rj.JobError) as ctx_r:
                    rj.register_policy(
                        cfg,
                        {
                            "policy_id": f"bad-rem-{secrets.token_hex(3)}",
                            "allowed_clients": ["agy"],
                            "drive_parent_grant": {
                                "remote": bad_remote,
                                "parent_prefix": "Org/Track",
                                "parent_folder_id": "PARENT_ID_12345678",
                                "allowed_subdir_pattern": r"^T1$",
                            },
                        },
                    )
                self.assertEqual(ctx_r.exception.code, "INVALID_POLICY")

            # Overwriting existing ACTIVE or REVOKED policy_id refused with POLICY_ALREADY_EXISTS!
            rj.register_policy(cfg, {"policy_id": "imm-policy", "allowed_clients": ["agy"]})
            with self.assertRaises(rj.JobError) as ctx_dup:
                rj.register_policy(cfg, {"policy_id": "imm-policy", "allowed_clients": ["agy"]})
            self.assertEqual(ctx_dup.exception.code, "POLICY_ALREADY_EXISTS")

            rj.revoke_policy(cfg, "imm-policy", reason="retired")
            with self.assertRaises(rj.JobError) as ctx_rev_dup:
                rj.register_policy(cfg, {"policy_id": "imm-policy", "allowed_clients": ["agy"]})
            self.assertEqual(ctx_rev_dup.exception.code, "POLICY_ALREADY_EXISTS")

            # bool (True) also rejected in job request quotas!
            rj.register_policy(cfg, {"policy_id": "req-int-pol", "allowed_clients": ["agy"]})
            with self.assertRaises(rj.JobError) as ctx_req_bool:
                rj.submit_job(
                    cfg,
                    {
                        "task_id": "task-bool-q",
                        "policy_id": "req-int-pol",
                        "quotas": {"max_segments": True},
                        "prompt": {"title": "T", "brief_markdown": "B"},
                    },
                )
            self.assertEqual(ctx_req_bool.exception.code, "INVALID_REQUEST")

    def test_high6_untrusted_work_json_sanitization_and_symlink_deliverable_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work_dir = root / "work"
            work_dir.mkdir()

            # Oversized, symlinked, and hardlinked JOB_RESULT.json are ignored safely!
            big_json = json.dumps({"status": "COMPLETE", "summary": "A" * 70_000})
            (work_dir / "JOB_RESULT.json").write_text(big_json, encoding="utf-8")
            self.assertIsNone(rj._read_optional_work_json(work_dir, "JOB_RESULT.json"))
            (work_dir / "JOB_RESULT.json").unlink()

            target_j = root / "external.json"
            target_j.write_text('{"status":"COMPLETE"}', encoding="utf-8")
            (work_dir / "JOB_RESULT.json").symlink_to(target_j)
            self.assertIsNone(rj._read_optional_work_json(work_dir, "JOB_RESULT.json"))
            (work_dir / "JOB_RESULT.json").unlink()

            hl_src = work_dir / "hl_src.json"
            hl_src.write_text('{"status":"COMPLETE"}', encoding="utf-8")
            os.link(hl_src, work_dir / "JOB_RESULT.json")
            self.assertIsNone(rj._read_optional_work_json(work_dir, "JOB_RESULT.json"))

            # Persisted job_result sanitized to bounded whitelisted keys!
            def bloated_launcher(*, workspace_id, job_id, segment_index, client_args, timeout_seconds):
                ws_rec, *_ = rw.load_and_verify_workspace(cfg.ws_config, workspace_id, verify_readonly_snapshot=False)
                wdir = Path(ws_rec["work_dir"])
                (wdir / "JOB_RESULT.json").write_text(
                    json.dumps(
                        {
                            "status": "complete",
                            "summary": "X" * 5000,
                            "deliverables_dir": "deliverables",
                            "blockers": [f"b{i}-" + ("z" * 400) for i in range(80)],
                            "pending_decisions": ["d1"],
                            "extra_injected_key": "MUST_BE_DROPPED",
                            "__proto__": {"evil": True},
                        }
                    ),
                    encoding="utf-8",
                )
                return 0, json.dumps({"status": "SUCCESS"}), ""

            cfg = self._make_configs(root, launcher=bloated_launcher)
            rj.register_policy(cfg, {"policy_id": "h6-pol", "allowed_clients": ["agy"], "quotas": {"max_segments": 1, "max_retries": 0}})
            sub = rj.submit_job(
                cfg,
                {
                    "task_id": "task-h6-san",
                    "policy_id": "h6-pol",
                    "prompt": {"title": "H6", "brief_markdown": "Sanitize result."},
                },
            )
            run_res = rj.run_job(cfg, sub["job"]["job_id"])
            jr = run_res["job"]["job_result"]
            self.assertEqual(set(jr.keys()), {"status", "summary", "deliverables_dir", "blockers", "pending_decisions"})
            self.assertEqual(jr["status"], "COMPLETE")
            self.assertEqual(len(jr["summary"]), 2000)
            self.assertEqual(len(jr["blockers"]), 50)
            self.assertEqual(len(jr["blockers"][0]), 300)

            # Symlinked deliverable file AND symlinked nested deliverables_dir ancestor ignored in fallback check!
            def symlink_dlv_launcher(*, workspace_id, job_id, segment_index, client_args, timeout_seconds):
                ws_rec, *_ = rw.load_and_verify_workspace(cfg2.ws_config, workspace_id, verify_readonly_snapshot=False)
                wdir = Path(ws_rec["work_dir"])
                dlv = wdir / "deliverables"
                dlv.mkdir(parents=True, exist_ok=True)
                sym_file = dlv / "fake.md"
                if not sym_file.exists() and not sym_file.is_symlink():
                    sym_file.symlink_to("/etc/hosts")
                return 0, json.dumps({"status": "SUCCESS"}), ""

            cfg2 = self._make_configs(root / "symdlv", launcher=symlink_dlv_launcher)
            rj.register_policy(cfg2, {"policy_id": "h6-sym", "allowed_clients": ["agy"], "quotas": {"max_segments": 1, "max_retries": 0}})
            sub2 = rj.submit_job(
                cfg2,
                {
                    "task_id": "task-h6-sym",
                    "policy_id": "h6-sym",
                    "prompt": {"title": "SymDlv", "brief_markdown": "Ignore symlinked deliverables."},
                },
            )
            res2 = rj.run_job(cfg2, sub2["job"]["job_id"])
            self.assertEqual(res2["job"]["research_outcome"], "MAX_SEGMENTS_REACHED")

            # Nested deliverables_dir with symlinked parent component also ignored!
            def nested_sym_launcher(*, workspace_id, job_id, segment_index, client_args, timeout_seconds):
                ws_rec, *_ = rw.load_and_verify_workspace(cfg3.ws_config, workspace_id, verify_readonly_snapshot=False)
                wdir = Path(ws_rec["work_dir"])
                real_outside = root / "outside_dlv"
                real_outside.mkdir(parents=True, exist_ok=True)
                (real_outside / "sub").mkdir(exist_ok=True)
                (real_outside / "sub" / "leaked.md").write_text("x\n", encoding="utf-8")
                nested_parent = wdir / "nest"
                if not nested_parent.exists() and not nested_parent.is_symlink():
                    nested_parent.symlink_to(real_outside)
                return 0, json.dumps({"status": "SUCCESS"}), ""

            cfg3 = self._make_configs(root / "nestsym", launcher=nested_sym_launcher)
            rj.register_policy(cfg3, {"policy_id": "h6-nest", "allowed_clients": ["agy"], "quotas": {"max_segments": 1, "max_retries": 0}})
            sub3 = rj.submit_job(
                cfg3,
                {
                    "task_id": "task-h6-nest",
                    "policy_id": "h6-nest",
                    "prompt": {"title": "NestSym", "brief_markdown": "Ignore symlinked parent.", "deliverables_dir": "nest/sub"},
                },
            )
            res3 = rj.run_job(cfg3, sub3["job"]["job_id"])
            self.assertEqual(res3["job"]["research_outcome"], "MAX_SEGMENTS_REACHED")

    def test_high19_drive_grant_and_policy_revocation_propagation_to_jobs_and_workspaces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_drive = FakeRcloneDrive()

            def ok_launcher(*, workspace_id, job_id, segment_index, client_args, timeout_seconds):
                ws_rec, *_ = rw.load_and_verify_workspace(cfg.ws_config, workspace_id, verify_readonly_snapshot=False)
                wdir = Path(ws_rec["work_dir"])
                dlv = wdir / "deliverables"
                dlv.mkdir(parents=True, exist_ok=True)
                (dlv / "out.md").write_text("# Deliverable\n", encoding="utf-8")
                (wdir / "JOB_RESULT.json").write_text(json.dumps({"status": "COMPLETE", "summary": "done"}), encoding="utf-8")
                return 0, json.dumps({"status": "SUCCESS"}), ""

            cfg = self._make_configs(root, fake_drive, launcher=ok_launcher)
            gov_cfg = ad.GovernanceConfig(
                governance_root=root / "gov-state",
                outbox_root=root / "outbox",
                storage=cfg.ws_config,
            )
            ad.register_drive_grant(
                gov_cfg,
                grant_id="dg-parent-track",
                prefix="gdrive:Org/Track",
                folder_id="PARENT_ID_12345678",
            )

            # Policy 1: test revoking research-policy/v1 blocks direct `research-workspace deliver` on job workspace!
            rj.register_policy(
                cfg,
                {
                    "policy_id": "pol-rev-direct",
                    "allowed_clients": ["agy"],
                    "drive_parent_grant": {
                        "remote": "gdrive:",
                        "parent_prefix": "Org/Track",
                        "parent_folder_id": "PARENT_ID_12345678",
                        "allowed_subdir_pattern": r"^REV-P1(?:-[A-Za-z0-9._-]+)?$",
                        "drive_grant_id": "dg-parent-track",
                        "governance_root": str(gov_cfg.governance_root),
                    },
                },
            )
            sub1 = rj.submit_job(
                cfg,
                {
                    "task_id": "task-rev-p1",
                    "policy_id": "pol-rev-direct",
                    "drive_delivery": {"subdir_name": "REV-P1", "source": "deliverables"},
                    "prompt": {"title": "P1", "brief_markdown": "Run no deliver."},
                },
            )
            res1 = rj.run_job(cfg, sub1["job"]["job_id"], no_deliver=True)
            wid1 = res1["job"]["workspace_id"]
            dest1 = res1["job"]["drive_target"]["full_prefix"]
            rj.revoke_policy(cfg, "pol-rev-direct", reason="policy revoked")
            with self.assertRaises(rw.WorkspaceError) as e_pol_rev:
                rw.deliver_from_workspace(cfg.ws_config, wid1, source="deliverables", destination=dest1)
            self.assertEqual(e_pol_rev.exception.code, "POLICY_CHANGED_OR_REVOKED")

            # Policy 2: revoking linked drive-grant/v1 blocks submit_job, run_job, AND direct workspace deliver!
            rj.register_policy(
                cfg,
                {
                    "policy_id": "pol-rev-grant",
                    "allowed_clients": ["agy"],
                    "drive_parent_grant": {
                        "remote": "gdrive:",
                        "parent_prefix": "Org/Track",
                        "parent_folder_id": "PARENT_ID_12345678",
                        "allowed_subdir_pattern": r"^REV-P2(?:-[A-Za-z0-9._-]+)?$",
                        "drive_grant_id": "dg-parent-track",
                        "governance_root": str(gov_cfg.governance_root),
                    },
                },
            )
            sub2 = rj.submit_job(
                cfg,
                {
                    "task_id": "task-rev-p2",
                    "policy_id": "pol-rev-grant",
                    "drive_delivery": {"subdir_name": "REV-P2", "source": "deliverables"},
                    "prompt": {"title": "P2", "brief_markdown": "Run no deliver."},
                },
            )
            jid2 = sub2["job"]["job_id"]
            res2 = rj.run_job(cfg, jid2, no_deliver=True)
            wid2 = res2["job"]["workspace_id"]
            dest2 = res2["job"]["drive_target"]["full_prefix"]

            ad.revoke_drive_grant(gov_cfg, "dg-parent-track", reason="grant revoked")
            with self.assertRaises(rj.JobError) as e_sub_dg:
                rj.submit_job(
                    cfg,
                    {
                        "task_id": "task-rev-p2-new",
                        "policy_id": "pol-rev-grant",
                        "prompt": {"title": "New", "brief_markdown": "Should fail."},
                    },
                )
            self.assertEqual(e_sub_dg.exception.code, "DRIVE_GRANT_REVOKED")

            with self.assertRaises(rj.JobError) as e_run_dg:
                rj.run_job(cfg, jid2)
            self.assertEqual(e_run_dg.exception.code, "DRIVE_GRANT_REVOKED")

            with self.assertRaises(rw.WorkspaceError) as e_ws_dg:
                rw.deliver_from_workspace(cfg.ws_config, wid2, source="deliverables", destination=dest2)
            self.assertEqual(e_ws_dg.exception.code, "DRIVE_GRANT_REVOKED")

    def test_high22_policy_task_pattern_caller_roots_and_cross_task_session_denial(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            allowed_repo = root / "repo-a"
            other_repo = root / "repo-b"
            allowed_repo.mkdir()
            other_repo.mkdir()

            host_cfg = self._make_configs(root, skip_caller_check=True)
            rj.register_policy(
                host_cfg,
                {
                    "policy_id": "scoped-pol",
                    "allowed_clients": ["agy"],
                    "allowed_task_id_pattern": r"^track-a-[0-9]+$",
                    "allowed_caller_roots": [str(allowed_repo)],
                },
            )
            rj.register_policy(
                host_cfg,
                {
                    "policy_id": "open-pol",
                    "allowed_clients": ["agy"],
                },
            )

            # 1. allowed_task_id_pattern enforced at submit_job!
            with self.assertRaises(rj.JobError) as e_pat:
                rj.submit_job(
                    host_cfg,
                    {
                        "task_id": "track-b-1",
                        "policy_id": "scoped-pol",
                        "prompt": {"title": "Wrong", "brief_markdown": "Bad task_id."},
                    },
                )
            self.assertEqual(e_pat.exception.code, "POLICY_TASK_DENIED")

            j_a1 = rj.submit_job(
                host_cfg,
                {
                    "task_id": "track-a-1",
                    "policy_id": "scoped-pol",
                    "prompt": {"title": "A1", "brief_markdown": "Track A 1."},
                },
            )["job"]["job_id"]
            j_a2 = rj.submit_job(
                host_cfg,
                {
                    "task_id": "track-a-2",
                    "policy_id": "scoped-pol",
                    "prompt": {"title": "A2", "brief_markdown": "Track A 2."},
                },
            )["job"]["job_id"]
            j_open = rj.submit_job(
                host_cfg,
                {
                    "task_id": "open-1",
                    "policy_id": "open-pol",
                    "prompt": {"title": "Open", "brief_markdown": "Open job."},
                },
            )["job"]["job_id"]

            # 2. Enforce real caller checks (skip_caller_boundary_check_for_test=False)!
            strict_cfg = self._make_configs(root, skip_caller_check=False)

            # Unauthorized canonical_root (even WITHOUT task_id bound!) denied on submit, run, status, result, recover, cancel, AND filtered in list_jobs!
            unauth_session = {
                "session_id": "crs-unauth-1",
                "session_mode": "canonical-readonly",
                "task_id": None,
                "canonical_root": str(other_repo.resolve()),
            }
            with mock.patch.object(rw, "find_matching_ancestor_session", return_value=unauth_session):
                for fn in (
                    lambda: rj.submit_job(
                        strict_cfg,
                        {
                            "task_id": "track-a-9",
                            "policy_id": "scoped-pol",
                            "prompt": {"title": "A9", "brief_markdown": "Denied caller."},
                        },
                    ),
                    lambda: rj.run_job(strict_cfg, j_a1),
                    lambda: rj.status_job(strict_cfg, j_a1),
                    lambda: rj.result_job(strict_cfg, j_a1),
                    lambda: rj.recover_job(strict_cfg, j_a1),
                    lambda: rj.cancel_job(strict_cfg, j_a1),
                    lambda: rj.list_jobs(strict_cfg, policy_id="scoped-pol"),
                ):
                    with self.assertRaises(rj.JobError) as e_caller:
                        fn()
                    self.assertEqual(e_caller.exception.code, "POLICY_CALLER_DENIED")

                # Unfiltered list_jobs hides jobs from restricted policies while returning open-pol jobs!
                listed_unauth = rj.list_jobs(strict_cfg)["jobs"]
                listed_ids = {r["job_id"] for r in listed_unauth}
                self.assertNotIn(j_a1, listed_ids)
                self.assertNotIn(j_a2, listed_ids)
                self.assertIn(j_open, listed_ids)

                # Policy admin strictly forbidden inside canonical-readonly!
                with self.assertRaises(rj.JobError) as e_adm:
                    rj.revoke_policy(strict_cfg, "scoped-pol")
                self.assertEqual(e_adm.exception.code, "POLICY_ADMIN_FORBIDDEN")

            # 3. Cross-task canonical-readonly session control MUST fail CALLER_TASK_SCOPE_DENIED!
            bound_a1_session = {
                "session_id": "crs-bound-a1",
                "session_mode": "canonical-readonly",
                "task_id": "track-a-1",
                "canonical_root": str(allowed_repo.resolve()),
            }
            with mock.patch.object(rw, "find_matching_ancestor_session", return_value=bound_a1_session):
                # Own task succeeds!
                self.assertEqual(rj.status_job(strict_cfg, j_a1)["status"]["job_id"], j_a1)
                self.assertEqual(rj.result_job(strict_cfg, j_a1)["result"]["job_id"], j_a1)
                listed_a1 = rj.list_jobs(strict_cfg)["jobs"]
                self.assertEqual([r["job_id"] for r in listed_a1], [j_a1])

                # Cross-task operations on track-a-2 MUST all fail CALLER_TASK_SCOPE_DENIED!
                for fn_cross in (
                    lambda: rj.status_job(strict_cfg, j_a2),
                    lambda: rj.result_job(strict_cfg, j_a2),
                    lambda: rj.run_job(strict_cfg, j_a2),
                    lambda: rj.recover_job(strict_cfg, j_a2),
                    lambda: rj.cancel_job(strict_cfg, j_a2),
                    lambda: rj.list_jobs(strict_cfg, task_id="track-a-2"),
                    lambda: rj.submit_job(
                        strict_cfg,
                        {
                            "task_id": "track-a-2",
                            "policy_id": "scoped-pol",
                            "prompt": {"title": "Cross", "brief_markdown": "Cross task."},
                        },
                    ),
                ):
                    with self.assertRaises(rj.JobError) as e_cross:
                        fn_cross()
                    self.assertEqual(e_cross.exception.code, "CALLER_TASK_SCOPE_DENIED")

            # 4. Tampered policy MUST NOT be swallowed in status/result/recover/cancel!
            ppath = rj._policy_path(host_cfg.state_root, "scoped-pol")
            orig_pol_txt = ppath.read_text(encoding="utf-8")
            try:
                tampered = json.loads(orig_pol_txt)
                tampered["allowed_caller_roots"] = []
                ppath.write_text(json.dumps(tampered), encoding="utf-8")
                os.chmod(ppath, 0o600)
                for fn_t in (
                    lambda: rj.status_job(host_cfg, j_a1),
                    lambda: rj.result_job(host_cfg, j_a1),
                    lambda: rj.recover_job(host_cfg, j_a1),
                    lambda: rj.cancel_job(host_cfg, j_a1),
                ):
                    with self.assertRaises(rj.JobError) as e_pt:
                        fn_t()
                    self.assertEqual(e_pt.exception.code, "POLICY_TAMPERED")
            finally:
                ppath.write_text(orig_pol_txt, encoding="utf-8")
                os.chmod(ppath, 0o600)

    def test_high23_mid_run_policy_revocation_halts_next_segment_and_delivery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # Part A: revoking policy during segment 1 halts segment 2!
            segs_a: list[int] = []

            def revoke_mid_seg_launcher(*, workspace_id, job_id, segment_index, client_args, timeout_seconds):
                segs_a.append(segment_index)
                ws_rec, *_ = rw.load_and_verify_workspace(cfg_a.ws_config, workspace_id, verify_readonly_snapshot=False)
                wdir = Path(ws_rec["work_dir"])
                (wdir / ".job_checkpoint.json").write_text(json.dumps({"needs_continuation": True}), encoding="utf-8")
                rj.revoke_policy(cfg_a, "pol-mid-seg", reason="revoked mid-run")
                return 0, json.dumps({"status": "SUCCESS"}), ""

            cfg_a = self._make_configs(root / "part-a", launcher=revoke_mid_seg_launcher)
            rj.register_policy(cfg_a, {"policy_id": "pol-mid-seg", "allowed_clients": ["agy"], "quotas": {"max_segments": 3}})
            jid_a = rj.submit_job(
                cfg_a,
                {
                    "task_id": "task-mid-seg",
                    "policy_id": "pol-mid-seg",
                    "prompt": {"title": "MidSeg", "brief_markdown": "Continue."},
                },
            )["job"]["job_id"]
            with self.assertRaises(rj.JobError) as e_seg:
                rj.run_job(cfg_a, jid_a)
            self.assertEqual(e_seg.exception.code, "POLICY_CHANGED_OR_REVOKED")
            self.assertEqual(segs_a, [1])

            # Part B: revoking policy at end of final segment halts delivery!
            fake_drive_b = FakeRcloneDrive()

            def revoke_before_dlv_launcher(*, workspace_id, job_id, segment_index, client_args, timeout_seconds):
                ws_rec, *_ = rw.load_and_verify_workspace(cfg_b.ws_config, workspace_id, verify_readonly_snapshot=False)
                wdir = Path(ws_rec["work_dir"])
                dlv = wdir / "deliverables"
                dlv.mkdir(parents=True, exist_ok=True)
                (dlv / "done.md").write_text("# Done\n", encoding="utf-8")
                (wdir / "JOB_RESULT.json").write_text(json.dumps({"status": "COMPLETE", "summary": "done"}), encoding="utf-8")
                rj.revoke_policy(cfg_b, "pol-mid-dlv", reason="revoked before delivery")
                return 0, json.dumps({"status": "SUCCESS"}), ""

            cfg_b = self._make_configs(root / "part-b", fake_drive_b, launcher=revoke_before_dlv_launcher)
            rj.register_policy(
                cfg_b,
                {
                    "policy_id": "pol-mid-dlv",
                    "allowed_clients": ["agy"],
                    "drive_parent_grant": {
                        "remote": "gdrive:",
                        "parent_prefix": "Org/Track",
                        "parent_folder_id": "PARENT_ID_12345678",
                        "allowed_subdir_pattern": r"^MID-DLV(?:-[A-Za-z0-9._-]+)?$",
                    },
                },
            )
            jid_b = rj.submit_job(
                cfg_b,
                {
                    "task_id": "task-mid-dlv",
                    "policy_id": "pol-mid-dlv",
                    "drive_delivery": {"subdir_name": "MID-DLV", "source": "deliverables"},
                    "prompt": {"title": "MidDlv", "brief_markdown": "Finish then revoke."},
                },
            )["job"]["job_id"]
            with self.assertRaises(rj.JobError) as e_dlv:
                rj.run_job(cfg_b, jid_b)
            self.assertEqual(e_dlv.exception.code, "POLICY_CHANGED_OR_REVOKED")
            self.assertEqual(fake_drive_b.copy_calls, 0)
            self.assertEqual(fake_drive_b.dry_run_calls, 0)

    def test_medium24_aba_revision3_superseded_refusal_and_concurrent_sibling_denial(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = self._make_configs(root)
            rj.register_policy(cfg, {"policy_id": "rev-pol", "allowed_clients": ["agy"]})

            req_a = {
                "task_id": "task-aba",
                "policy_id": "rev-pol",
                "idempotency_key": "idem-aba",
                "prompt": {"title": "ABA", "brief_markdown": "Contract A"},
            }
            req_b = {**req_a, "prompt": {"title": "ABA", "brief_markdown": "Contract B"}}

            r1 = rj.submit_job(cfg, req_a)
            self.assertEqual(r1["job"]["revision"], 1)
            r2 = rj.submit_job(cfg, req_b)
            self.assertEqual(r2["job"]["revision"], 2)
            # Resubmitting Contract A MUST create rev 3 (NEVER resurrect rev 1)!
            r3 = rj.submit_job(cfg, req_a)
            self.assertFalse(r3["idempotent_reused"])
            self.assertEqual(r3["job"]["revision"], 3)
            self.assertEqual(r3["job"]["superseded_job_id"], r2["job"]["job_id"])
            self.assertNotEqual(r3["job"]["job_id"], r1["job"]["job_id"])

            # Submitting Contract A again immediately reuses rev 3!
            r3_dup = rj.submit_job(cfg, req_a)
            self.assertTrue(r3_dup["idempotent_reused"])
            self.assertEqual(r3_dup["job"]["job_id"], r3["job"]["job_id"])

            # Running superseded rev 1 or rev 2 fails JOB_SUPERSEDED!
            for old_id in (r1["job"]["job_id"], r2["job"]["job_id"]):
                with self.assertRaises(rj.JobError) as e_sup:
                    rj.run_job(cfg, old_id)
                self.assertEqual(e_sup.exception.code, "JOB_SUPERSEDED")

            # Live orchestrator on sibling rev 1 blocks running rev 3 with TASK_CONCURRENT_REVISION_ACTIVE!
            rec1, key1, mp1, _ap1, lp1 = rj._load_and_verify_job(cfg, r1["job"]["job_id"])
            with rw._file_lock(lp1):
                rec1["active_orchestrator"] = rw.current_process_identity()
                rj._sign_and_write_job(mp1, rec1, key1)
            with self.assertRaises(rj.JobError) as e_conc:
                rj.run_job(cfg, r3["job"]["job_id"])
            self.assertEqual(e_conc.exception.code, "TASK_CONCURRENT_REVISION_ACTIVE")

    def test_medium7_to_14_and_low15_16_18_25_hardening_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            in_root = root / "in_allowed"
            in_root.mkdir()
            (in_root / "note.md").write_text("ok\n", encoding="utf-8")
            fake_drive = FakeRcloneDrive(drive_files={"DRIVE_DOC_111111": b"doc content\n"})

            def complete_launcher(*, workspace_id, job_id, segment_index, client_args, timeout_seconds):
                ws_rec, *_ = rw.load_and_verify_workspace(cfg.ws_config, workspace_id, verify_readonly_snapshot=False)
                wdir = Path(ws_rec["work_dir"])
                dlv = wdir / "deliverables"
                dlv.mkdir(parents=True, exist_ok=True)
                (dlv / "final.md").write_text("# Final\n", encoding="utf-8")
                (wdir / "JOB_RESULT.json").write_text(json.dumps({"status": "COMPLETE", "summary": "done"}), encoding="utf-8")
                return 0, json.dumps({"status": "SUCCESS"}), ""

            cfg = self._make_configs(root, fake_drive, launcher=complete_launcher)
            rj.register_policy(
                cfg,
                {
                    "policy_id": "misc-pol",
                    "allowed_clients": ["agy"],
                    "allowed_input_roots": [str(in_root)],
                    "allowed_drive_file_ids": ["DRIVE_DOC_111111"],
                    "drive_parent_grant": {
                        "remote": "gdrive:",
                        "parent_prefix": "Org/Track",
                        "parent_folder_id": "PARENT_ID_12345678",
                        "allowed_subdir_pattern": r"^MISC(?:-[A-Za-z0-9._-]+)?$",
                    },
                },
            )

            # MEDIUM-7: lexical-first path-probing refusal (both existing & non-existent outside paths -> POLICY_INPUT_DENIED).
            for probe_path in ("/etc/hosts", "/nonexistent_probe_xyz_99999/secret.txt"):
                with self.subTest(probe=probe_path), self.assertRaises(rj.JobError) as e_p:
                    rj.submit_job(
                        cfg,
                        {
                            "task_id": "task-m7",
                            "policy_id": "misc-pol",
                            "local_inputs": [{"alias": "probe", "path": probe_path, "kind": "file", "required": True}],
                            "prompt": {"title": "M7", "brief_markdown": "Probe"},
                        },
                    )
                self.assertEqual(e_p.exception.code, "POLICY_INPUT_DENIED")

            # MEDIUM-9: _run_rclone_job wraps missing rclone as RCLONE_EXEC_FAILED & _fetch_drive_input_file unlinks partial file.
            bad_ws_cfg = rw.StorageConfig(
                state_root=root / "ws-bad-rclone",
                data_root=root / "ws-bad-data",
                rclone_bin=root / "no_such_rclone",
                skip_governed_wc_check_for_test=True,
            )
            with self.assertRaises(rj.JobError) as e_rc:
                rj._run_rclone_job(["version"], bad_ws_cfg)
            self.assertEqual(e_rc.exception.code, "RCLONE_EXEC_FAILED")

            empty_drive = FakeRcloneDrive(drive_files={"EMPTY_ID_111111": b""})
            empty_ws_cfg = rw.StorageConfig(
                state_root=root / "ws-empty",
                data_root=root / "ws-empty-data",
                rclone_runner=empty_drive,
                skip_governed_wc_check_for_test=True,
            )
            bad_dest = root / "fetched_empty.md"
            with self.assertRaises(rj.JobError) as e_empty:
                rj._fetch_drive_input_file(
                    {"alias": "d", "file_id": "EMPTY_ID_111111", "filename": "empty.md", "remote": "gdrive:"},
                    bad_dest,
                    empty_ws_cfg,
                    max_file_bytes=1024,
                )
            self.assertEqual(e_empty.exception.code, "DRIVE_INPUT_FETCH_FAILED")
            self.assertFalse(bad_dest.exists())

            # MEDIUM-10: drive_inputs alias collisions with local_inputs / job_contract & duplicate (alias, filename).
            for bad_req in (
                {
                    "task_id": "task-m10-a",
                    "policy_id": "misc-pol",
                    "local_inputs": [{"alias": "shared", "path": str(in_root), "kind": "dir"}],
                    "drive_inputs": [{"alias": "shared", "file_id": "DRIVE_DOC_111111", "filename": "a.md"}],
                    "prompt": {"title": "M10", "brief_markdown": "Alias collision"},
                },
                {
                    "task_id": "task-m10-b",
                    "policy_id": "misc-pol",
                    "drive_inputs": [{"alias": "job_contract", "file_id": "DRIVE_DOC_111111", "filename": "a.md"}],
                    "prompt": {"title": "M10", "brief_markdown": "Reserved alias"},
                },
                {
                    "task_id": "task-m10-c",
                    "policy_id": "misc-pol",
                    "drive_inputs": [
                        {"alias": "docs", "file_id": "DRIVE_DOC_111111", "filename": "dup.md"},
                        {"alias": "docs", "file_id": "DRIVE_DOC_111111", "filename": "dup.md"},
                    ],
                    "prompt": {"title": "M10", "brief_markdown": "Duplicate target"},
                },
            ):
                with self.subTest(tid=bad_req["task_id"]), self.assertRaises(rj.JobError) as e_col:
                    rj.submit_job(cfg, bad_req)
                self.assertEqual(e_col.exception.code, "INVALID_REQUEST")

            # LOW-25: leading '-' model name refused!
            with self.assertRaises(rj.JobError) as e_mod:
                rj.submit_job(
                    cfg,
                    {
                        "task_id": "task-l25",
                        "policy_id": "misc-pol",
                        "prompt": {"title": "L25", "brief_markdown": "Bad model", "model": "-badmodel"},
                    },
                )
            self.assertEqual(e_mod.exception.code, "INVALID_REQUEST")

            # MEDIUM-11: crash during DRY_RUN_PENDING resets to DRY_RUN_FAILED (does NOT skip dry-run),
            # recover_job(deliver=True, resume=False) refuses PREFLIGHT_PASSED, cancel_job refuses VERIFIED_DELIVERED!
            sub_m11 = rj.submit_job(
                cfg,
                {
                    "task_id": "task-m11",
                    "policy_id": "misc-pol",
                    "drive_delivery": {"subdir_name": "MISC", "source": "deliverables"},
                    "prompt": {"title": "M11", "brief_markdown": "State machine checks."},
                },
            )
            jid_m11 = sub_m11["job"]["job_id"]
            # Run without delivery first so workspace + deliverables exist.
            rj.run_job(cfg, jid_m11, no_deliver=True)
            rec, key, mp, _ap, lp = rj._load_and_verify_job(cfg, jid_m11)
            # Test recover_job(deliver=True, resume=False) on PREFLIGHT_PASSED -> JOB_NOT_READY_FOR_DELIVERY.
            with rw._file_lock(lp):
                rec["state"] = "PREFLIGHT_PASSED"
                rj._sign_and_write_job(mp, rec, key)
            with self.assertRaises(rj.JobError) as e_not_ready:
                rj.recover_job(cfg, jid_m11, deliver=True, resume=False)
            self.assertEqual(e_not_ready.exception.code, "JOB_NOT_READY_FOR_DELIVERY")

            # Simulate crash during DRY_RUN_PENDING with dead orchestrator -> recover MUST set DRY_RUN_FAILED & NOT skip dry-run!
            rec, key, mp, _ap, lp = rj._load_and_verify_job(cfg, jid_m11)
            with rw._file_lock(lp):
                rec["state"] = "DELIVERING"
                rec["delivery_status"] = "DRY_RUN_PENDING"
                rec["dry_run_receipt"] = None
                rec["active_orchestrator"] = {"pid": 999999, "boot_id": "dead-boot", "start_ticks": 1}
                rj._sign_and_write_job(mp, rec, key)
            rec_dry = rj.recover_job(cfg, jid_m11)
            self.assertEqual(rec_dry["job"]["state"], "DELIVERY_FAILED")
            self.assertEqual(rec_dry["job"]["delivery_status"], "DRY_RUN_FAILED")

            # Now deliver via recover_job(deliver=True) -> MUST run dry-run (dry_run_calls increments from 0 to 1)!
            self.assertEqual(fake_drive.dry_run_calls, 0)
            rec_dlv = rj.recover_job(cfg, jid_m11, deliver=True, resume=False)
            self.assertEqual(rec_dlv["job"]["state"], "VERIFIED_DELIVERED")
            self.assertEqual(fake_drive.dry_run_calls, 1)

            # cancel_job MUST refuse VERIFIED_DELIVERED!
            with self.assertRaises(rj.JobError) as e_can_dlv:
                rj.cancel_job(cfg, jid_m11, reason="too late")
            self.assertEqual(e_can_dlv.exception.code, "JOB_ALREADY_DELIVERED")

            # MEDIUM-12: streaming egress chunk cap MAX_STREAM_CHUNK_BYTES & client disconnect handling!
            oversize_sock = root / "oversize_chunk.sock"
            srv_ready = threading.Event()

            def _serve_oversize_chunk() -> None:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv_s:
                    srv_s.bind(str(oversize_sock))
                    srv_s.listen(1)
                    srv_ready.set()
                    conn, _ = srv_s.accept()
                    with conn:
                        conn.recv(4096)
                        conn.sendall(struct.pack("!I", egress_client.MAX_STREAM_CHUNK_BYTES + 1))

            t_os = threading.Thread(target=_serve_oversize_chunk, daemon=True)
            t_os.start()
            self.assertTrue(srv_ready.wait(timeout=5.0))
            dest_cap = root / "cap_fail.bin"
            with self.assertRaises(egress_client.EgressFetchError) as e_cap:
                egress_client.download_file(
                    "https://test.example/x",
                    dest_cap,
                    socket_path=str(oversize_sock),
                    stream=True,
                )
            self.assertEqual(e_cap.exception.code, "EGRESS_PROTOCOL_ERROR")
            self.assertFalse(dest_cap.exists())
            t_os.join(timeout=5)

            # MEDIUM-13: untrusted agent-session binary refused & _read_bounded_tail bounds large logs!
            empty_home = root / "empty_home"
            empty_home.mkdir()
            untrusted_bin_dir = root / "untrusted_bin"
            untrusted_bin_dir.mkdir()
            fake_sess = untrusted_bin_dir / "agent-session"
            fake_sess.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_sess.chmod(0o755)
            with (
                mock.patch.dict(os.environ, {"HOME": str(empty_home), "PATH": str(untrusted_bin_dir)}),
                mock.patch.object(sys, "argv", [str(untrusted_bin_dir / "research-workspace")]),
                self.assertRaises(rj.JobError) as e_sbin,
            ):
                rj._resolve_trusted_agent_session_bin()
            self.assertEqual(e_sbin.exception.code, "SESSION_BIN_UNSAFE")

            big_log = root / "big.log"
            big_log.write_bytes((b"A" * 300_000) + b"TAIL_MARKER_END")
            tail_txt = rj._read_bounded_tail(big_log, max_bytes=1024)
            self.assertEqual(len(tail_txt), 1024)
            self.assertTrue(tail_txt.endswith("TAIL_MARKER_END"))

            # MEDIUM-14: private key PEM with line-start anchor spanning exact 256 KiB chunk boundary caught!
            in_b14 = root / "in_b14"
            in_b14.mkdir()
            (in_b14 / "chunk_key.txt").write_bytes(
                (b"X" * (262144 - 12)) + b"\n-----BEGIN PRIVATE KEY-----\nMIIE..."
            )
            with self.assertRaises(rw.WorkspaceError) as e_b14:
                rw._materialize_readonly_inputs(
                    root / "ro_b14",
                    readonly_files=[],
                    readonly_git_exports=[],
                    readonly_dirs=[f"k={in_b14}"],
                    state_root=root / "ws-b14-state",
                )
            self.assertEqual(e_b14.exception.code, "SENSITIVE_CONTENT_BLOCKED")

            # LOW-15: default egress SSL context enforces TLS >= 1.2!
            self.assertEqual(egress._default_ssl_context().minimum_version, ssl.TLSVersion.TLSv1_2)

            # LOW-16: strict PEM headers reject mismatched BEGIN/END labels and non-CERTIFICATE headers!
            cert_ok, _ = _generate_self_signed_cert_and_key(root, name="l16", is_ca=False)
            cert_txt = cert_ok.read_text(encoding="utf-8")
            self.assertFalse(
                rw.is_valid_public_x509_pem_bytes(
                    cert_txt.replace("-----BEGIN CERTIFICATE-----", "-----BEGIN X509 CERTIFICATE-----").encode("utf-8")
                )
            )
            self.assertFalse(
                rw.is_valid_public_x509_pem_bytes(
                    cert_txt.replace("-----END CERTIFICATE-----", "-----END TRUSTED CERTIFICATE-----").encode("utf-8")
                )
            )

    def test_canonical_readonly_host_dispatcher_decoupling_and_security(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rj-dispatch-") as td:
            root = Path(td).resolve()
            state_root = root / "jobs-state"
            staging_root = root / "jobs-staging"
            ws_state = root / "ws-state"
            ws_data = root / "ws-data"
            in_root = root / "inputs"
            in_root.mkdir()
            (in_root / "note.txt").write_text("clean research input\n", encoding="utf-8")
            unit_dir = root / "systemd-user"
            fake_rw = root / "fake-research-workspace"
            fake_rw.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_rw, 0o755)

            drive_store: dict[str, dict[str, Any]] = {}

            def fake_rclone(args: list[str]) -> tuple[int, str, str]:
                if args[:2] == ["mkdir", "gdrive:Org/TestParent/rj-disp-out"]:
                    return 0, "", ""
                if args[:2] == ["lsjson", "gdrive:Org/TestParent"]:
                    return (
                        0,
                        json.dumps([{"Name": "rj-disp-out", "ID": "folder-disp-123", "IsDir": True}]),
                        "",
                    )
                if args[:1] == ["lsjson"]:
                    return 0, json.dumps([]), ""
                if args[:1] == ["copy"]:
                    return 0, "", ""
                return 0, "", ""

            ws_cfg = rw.StorageConfig(
                state_root=ws_state,
                data_root=ws_data,
                rclone_runner=fake_rclone,
                bwrap_bin=Path("/usr/bin/bwrap"),
            )
            host_cfg = rj.JobStorageConfig(
                state_root=state_root,
                staging_root=staging_root,
                ws_config=ws_cfg,
                skip_caller_boundary_check_for_test=True,
                host_dispatcher_active_check=lambda: True,
            )

            # 1. install_job_dispatcher creates owned units, backs up on reinstall, refuses unowned/symlinked.
            inst1 = rj.install_job_dispatcher(host_cfg, unit_dir=unit_dir, rw_bin=fake_rw, enable=False)
            self.assertTrue(inst1["ok"])
            path_u = unit_dir / rj.DISPATCHER_PATH_UNIT
            svc_u = unit_dir / rj.DISPATCHER_SERVICE_UNIT
            self.assertTrue(path_u.read_text(encoding="utf-8").startswith(rj.DISPATCHER_UNIT_MARKER))
            self.assertIn("job", svc_u.read_text(encoding="utf-8"))
            self.assertIn("dispatch-pending", svc_u.read_text(encoding="utf-8"))

            inst2 = rj.install_job_dispatcher(host_cfg, unit_dir=unit_dir, rw_bin=fake_rw, enable=False)
            self.assertEqual(len(inst2["backups"]), 4)

            unowned_dir = root / "unowned-units"
            unowned_dir.mkdir()
            (unowned_dir / rj.DISPATCHER_PATH_UNIT).write_text("user owned\n", encoding="utf-8")
            with self.assertRaises(rj.JobError) as ctx_un:
                rj.install_job_dispatcher(host_cfg, unit_dir=unowned_dir, rw_bin=fake_rw, enable=False)
            self.assertEqual(ctx_un.exception.code, "UNIT_NOT_OWNED")

            # 2. Register active host policy.
            pol = rj.register_policy(
                host_cfg,
                {
                    "policy_id": "pol-dispatch-test",
                    "allowed_task_id_pattern": "^task-disp-[0-9]+$",
                    "allowed_caller_roots": [str(root)],
                    "allowed_input_roots": [str(in_root)],
                    "allowed_drive_parent_prefix": "gdrive:Org/TestParent/",
                    "allowed_drive_parent_folder_id": "parent-fid-1",
                    "allowed_drive_subdir_pattern": "^rj-disp-[a-z0-9-]+$",
                    "allowed_network_profiles": ["offline"],
                    "allowed_domains": [],
                },
            )
            self.assertTrue(pol["ok"])

            # 3. Guarded canonical-readonly caller CANNOT run install-dispatcher or dispatch-pending!
            canon_caller = {
                "mode": "canonical-readonly",
                "session_id": "crs-test-1",
                "task_id": "task-disp-1",
                "canonical_root": str(root),
            }
            req_payload = {
                "policy_id": "pol-dispatch-test",
                "task_id": "task-disp-1",
                "idempotency_key": "idem-disp-1",
                "objective": "Verify decoupled dispatch",
                "prompt": {"brief_markdown": "Produce summary"},
                "local_inputs": [{"alias": "in1", "path": str(in_root)}],
                "drive_output": {"subdir": "rj-disp-out"},
                "network_profile": "offline",
                "expected_outputs": ["report.md"],
            }
            req_file = root / "req.json"
            req_file.write_text(json.dumps(req_payload), encoding="utf-8")

            with mock.patch.object(rj, "_get_caller_context", return_value=canon_caller):
                with self.assertRaises(rj.JobError) as ctx_inst_forb:
                    rj.install_job_dispatcher(host_cfg, unit_dir=unit_dir, rw_bin=fake_rw, enable=False)
                self.assertEqual(ctx_inst_forb.exception.code, "POLICY_ADMIN_FORBIDDEN")
                with self.assertRaises(rj.JobError) as ctx_disp_forb:
                    rj.dispatch_pending_jobs(host_cfg)
                self.assertEqual(ctx_disp_forb.exception.code, "POLICY_ADMIN_FORBIDDEN")

                # 4. Strict canonical-readonly `job submit --run` decouples cleanly to host dispatcher!
                args_ns = argparse.Namespace(
                    subcommand="job",
                    job_action="submit",
                    request_file=str(req_file),
                    request_b64=None,
                    policy_id="pol-dispatch-test",
                    task_id="task-disp-1",
                    idempotency_key="idem-disp-1",
                    max_segments=None,
                    run=True,
                    wait=False,
                    no_deliver=True,
                    json=True,
                )
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = rj.dispatch_job_or_policy_cli(args_ns, host_cfg)
                self.assertEqual(rc, 0)
                sub_out = json.loads(buf.getvalue())
                self.assertTrue(sub_out["ok"])
                self.assertTrue(sub_out["dispatched_to_host_worker"])
                self.assertEqual(sub_out["execution_mode"], "host_dispatcher_decoupled")
                self.assertFalse(sub_out["ran"])
                jid = sub_out["job"]["job_id"]
                self.assertTrue(sub_out["job"]["host_dispatch"]["requested"])
                self.assertTrue(rj._dispatch_trigger_path(state_root).is_file())

            # 5. Host dispatcher claims & advances ONLY signed jobs (and respects policy revocation!).
            ran_ids: list[str] = []

            def fake_run_job(_cfg: rj.JobStorageConfig, job_id: str, **_kw: Any) -> dict[str, Any]:
                ran_ids.append(job_id)
                return {"ok": True, "job": {"job_id": job_id, "state": "COMPLETE", "delivery_status": None}}

            with mock.patch.object(rj, "run_job", side_effect=fake_run_job):
                disp_res = rj.dispatch_pending_jobs(host_cfg)
            self.assertTrue(disp_res["ok"])
            self.assertEqual(disp_res["dispatched_count"], 1)
            self.assertEqual(ran_ids, [jid])
            # Second pass must NOT re-dispatch the same job (requested cleared before run_job).
            with mock.patch.object(rj, "run_job", side_effect=fake_run_job):
                disp_res2 = rj.dispatch_pending_jobs(host_cfg)
            self.assertEqual(disp_res2["dispatched_count"], 0)
            self.assertEqual(len(ran_ids), 1)
            _ = drive_store


if __name__ == "__main__":
    unittest.main()
