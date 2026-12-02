from __future__ import annotations

import argparse
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_toolchain import __version__
from agent_toolchain import wc_deliver as wd

HEX40_A = "a" * 40
HEX40_B = "b" * 40
HEX40_C = "c" * 40
HEX64_A = "1" * 64
HEX64_B = "2" * 64


def _clean_git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ):
        env.pop(key, None)
    env.update(
        {
            "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GCM_INTERACTIVE": "Never",
            "GIT_AUTHOR_NAME": "Deliver Tester",
            "GIT_AUTHOR_EMAIL": "tester@example.invalid",
            "GIT_COMMITTER_NAME": "Deliver Tester",
            "GIT_COMMITTER_EMAIL": "tester@example.invalid",
        }
    )
    if extra:
        env.update(extra)
    return env


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env or _clean_git_env(),
        check=True,
    )
    return res.stdout.strip()


def _parse_trailing_json(text: str) -> dict:
    decoder = json.JSONDecoder()
    idx = text.rfind("\n{")
    start = idx + 1 if idx != -1 else text.find("{")
    if start == -1:
        raise AssertionError(f"no JSON object found in output:\n{text}")
    obj, _ = decoder.raw_decode(text[start:])
    assert isinstance(obj, dict)
    return obj


class WcDeliverUnitTests(unittest.TestCase):
    def test_version_flag_works_without_repo(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
            wd.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(buf.getvalue().strip(), f"wc-deliver {__version__}")

    def test_parse_json_object_rejects_empty_invalid_and_non_object(self) -> None:
        for bad in ("", "   ", "{not json", "[1, 2, 3]"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                wd.parse_json_object(bad, context="probe")

    def test_clear_own_runtime_binding_handles_1365_and_1366_cleanly(self) -> None:
        own_binding = (
            'runtime:process-v1:{"holder":{"client_id":"cli","session_id":"s1","run_id":"r-own"}}'
        )
        other_binding = (
            'runtime:process-v1:{"holder":{"client_id":"cli","session_id":"s1","run_id":"r-other"}}'
        )
        session = {"repo": "/r", "owner": "dev", "path": "/wt", "client": "cli", "session": "s1"}

        # WC 1.36.5: own binding present -> removes ONLY our exact run_id binding.
        row = {
            "path": "/wt",
            "record_version": 7,
            "external_bindings": [own_binding, other_binding],
        }
        with (
            mock.patch.object(wd, "worktree", side_effect=[row, row]),
            mock.patch.object(wd, "controller") as mock_ctrl,
        ):
            wd._clear_own_runtime_binding(session, "r-own")
        mock_ctrl.assert_called_once_with(
            "binding-remove",
            "--repo",
            "/r",
            "--path",
            "/wt",
            "--expected-record-version",
            "7",
            "--owner",
            "dev",
            "--binding",
            own_binding,
        )

        # WC 1.36.6+: own binding already auto-cleaned -> clean no-op.
        row_clean = {"path": "/wt", "record_version": 8, "external_bindings": [other_binding]}
        with (
            mock.patch.object(wd, "worktree", return_value=row_clean),
            mock.patch.object(wd, "controller") as mock_ctrl_noop,
        ):
            wd._clear_own_runtime_binding(session, "r-own")
        mock_ctrl_noop.assert_not_called()

    def test_submit_routes_first_push_skip_resume_and_refuses_divergence(self) -> None:
        base_args = argparse.Namespace(
            repo="/repo",
            owner="dev",
            remote="origin",
            path="/wt",
            module="core",
            client_id="cli",
            session_id="sess-1",
        )
        wt_row = {
            "path": "/wt",
            "owner": "dev",
            "record_version": 3,
            "task_key": "task-1",
            "module": "core",
            "allocation_id": "alloc-src",
        }
        cand_row = {"path": "/cand", "allocation_id": "alloc-cand"}

        # 1. Remote branch exists at older ancestor with matching upstream -> --resume-publish
        with (
            mock.patch.object(wd, "worktree", side_effect=[wt_row, wt_row, cand_row]),
            mock.patch.object(wd, "git", side_effect=["", HEX40_B, "feat/demo"]),
            mock.patch.object(wd, "ls_remote_oid", side_effect=[HEX40_A, HEX40_B]),
            mock.patch.object(wd, "git_config_get", side_effect=["origin", "refs/heads/feat/demo"]),
            mock.patch.object(wd, "git_run", return_value=(0, "", "")),
            mock.patch.object(wd, "is_ancestor", return_value=True),
            mock.patch.object(wd, "finalizer", return_value={"status": "success"}) as mock_fin,
            mock.patch.object(
                wd,
                "controller",
                side_effect=[
                    {"code": "HANDOFF"},
                    {"intent_id": "intent-1"},
                    {"intent_id": "intent-1", "allocation_id": "alloc-cand", "candidate_oid": HEX40_B},
                ],
            ),
            redirect_stdout(io.StringIO()),
        ):
            wd.submit(base_args)
        called_argv, called_mode, _ = mock_fin.call_args.args
        self.assertEqual(called_mode, "resume")
        self.assertIn("--resume-publish", called_argv)

        # 2. Diverged remote branch -> refused before calling git-finalize
        with (
            mock.patch.object(wd, "worktree", return_value=wt_row),
            mock.patch.object(wd, "git", side_effect=["", HEX40_B, "feat/demo"]),
            mock.patch.object(wd, "ls_remote_oid", return_value=HEX40_A),
            mock.patch.object(wd, "git_config_get", side_effect=["origin", "refs/heads/feat/demo"]),
            mock.patch.object(wd, "git_run", return_value=(0, "", "")),
            mock.patch.object(wd, "is_ancestor", return_value=False),
            mock.patch.object(wd, "finalizer") as mock_fin_div,
            self.assertRaises(SystemExit) as ctx,
        ):
            wd.submit(base_args)
        self.assertIn("refusing force-push", str(ctx.exception))
        mock_fin_div.assert_not_called()

    def test_verify_branch_review_baseline_lag_ahead_bounded_and_explicit_override(self) -> None:
        row = {"record_version": 4}
        args = argparse.Namespace(
            repo="/repo",
            owner="dev",
            mainline="main",
            reviewed_bounded_snapshot=None,
        )

        # Lagging local main -> recommends canonical-refresh
        with (
            mock.patch.object(wd, "git_run", return_value=(0, HEX40_A + "\n", "")),
            mock.patch.object(wd, "is_ancestor", return_value=True),
            self.assertRaises(SystemExit) as ctx_lag,
        ):
            wd.verify_branch_review(
                args, row=row, path="/wt/cand", branch="int/b", oid=HEX40_C, expected_base=HEX40_B
            )
        self.assertIn("canonical-refresh", str(ctx_lag.exception))

        # Ahead local main -> recommends integration-refresh
        with (
            mock.patch.object(wd, "git_run", return_value=(0, HEX40_C + "\n", "")),
            mock.patch.object(wd, "is_ancestor", side_effect=[False, True]),
            self.assertRaises(SystemExit) as ctx_ahead,
        ):
            wd.verify_branch_review(
                args, row=row, path="/wt/cand", branch="int/b", oid=HEX40_C, expected_base=HEX40_B
            )
        self.assertIn("integration-refresh", str(ctx_ahead.exception))

        # Truncated/partial branch-review -> refuses by default and prints gap report
        err_buf = io.StringIO()
        partial_summary = {
            "command": "branch-review",
            "head": HEX40_C,
            "repository": "cand",
            "snapshot_id": HEX64_A,
            "status": "partial",
            "truncated": True,
            "evidence_gap": True,
            "artifact": "/tmp/snap.json",
        }
        partial_read = {
            "evidence_schema_version": 1,
            "command": "branch-review",
            "snapshot_id": HEX64_A,
            "repository": "cand",
            "status": "partial",
            "truncated": True,
            "evidence_gap": True,
            "evidence": {
                "fields": {
                    "target_ref": "refs/heads/int/b",
                    "target_head": HEX40_C,
                    "base_commit": HEX40_B,
                    "merge_base_commit": HEX40_B,
                }
            },
        }
        index_read = {
            "evidence": {
                "evidence_gaps": [
                    {"kind": "file_limit", "subject": "src/big.py", "reason": "exceeded", "omitted": 1}
                ]
            }
        }
        with (
            mock.patch.object(wd, "git_run", return_value=(0, HEX40_B + "\n", "")),
            mock.patch.object(
                wd, "snapshot_runner", side_effect=[partial_summary, partial_read, index_read]
            ),
            redirect_stderr(err_buf),
            self.assertRaises(SystemExit) as ctx_partial,
        ):
            wd.verify_branch_review(
                args, row=row, path="/wt/cand", branch="int/b", oid=HEX40_C, expected_base=HEX40_B
            )
        self.assertIn("explicit manual gap review required", str(ctx_partial.exception))
        gap_json = json.loads(err_buf.getvalue())
        self.assertEqual(gap_json["error"], "SNAPSHOT_COVERAGE_INCOMPLETE")
        self.assertEqual(gap_json["gap_count"], 1)
        self.assertEqual(gap_json["gaps"][0]["subject"], "src/big.py")

        # Explicit --reviewed-bounded-snapshot accepts verified partial review
        args_bounded = argparse.Namespace(
            repo="/repo",
            owner="dev",
            mainline="main",
            reviewed_bounded_snapshot=HEX64_A,
        )
        with mock.patch.object(wd, "snapshot_runner", return_value=partial_read):
            ref, summary = wd.verify_branch_review(
                args_bounded,
                row=row,
                path="/wt/cand",
                branch="int/b",
                oid=HEX40_C,
                expected_base=HEX40_B,
            )
        self.assertEqual(ref, f"snapshot-runner:bounded:{HEX64_A}")
        self.assertEqual(summary["coverage"], "bounded_explicitly_reviewed")

        # Passing --reviewed-bounded-snapshot for a complete snapshot is rejected
        complete_read = dict(partial_read, status="complete", truncated=False, evidence_gap=False)
        with (
            mock.patch.object(wd, "snapshot_runner", return_value=complete_read),
            self.assertRaises(SystemExit) as ctx_complete,
        ):
            wd.verify_branch_review(
                args_bounded,
                row=row,
                path="/wt/cand",
                branch="int/b",
                oid=HEX40_C,
                expected_base=HEX40_B,
            )
        self.assertIn("is complete", str(ctx_complete.exception))

    def test_register_reproducible_venv_opt_in_guards_and_registration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wc-deliver-venv-") as td:
            checkout = Path(td) / "cand"
            checkout.mkdir()
            row = {
                "path": str(checkout),
                "record_version": 2,
                "disposable_resources": [],
            }

            # Default (opt-in disabled): never inspects or registers
            args_off = argparse.Namespace(repo="/repo", owner="dev", register_reproducible_venv=False)
            with mock.patch.object(wd, "controller") as mock_ctrl:
                out_row, meta = wd._ensure_reproducible_venv_registered(args_off, row)
            self.assertEqual(out_row, row)
            self.assertEqual(meta["status"], "not_requested")
            mock_ctrl.assert_not_called()

            # Opt-in enabled with extra unclassified ignored file -> refused fail-closed
            args_on = argparse.Namespace(repo="/repo", owner="dev", register_reproducible_venv=True)
            (checkout / ".venv").mkdir()
            (checkout / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            with (
                mock.patch.object(
                    wd, "_inspect_candidate_ignored_entries", return_value=([], [".venv", "dist"])
                ),
                mock.patch.object(wd, "controller") as mock_ctrl_extra,
                self.assertRaises(SystemExit) as ctx_extra,
            ):
                wd._ensure_reproducible_venv_registered(args_on, row)
            self.assertIn("unclassified ignored paths besides .venv", str(ctx_extra.exception))
            mock_ctrl_extra.assert_not_called()

            # Opt-in enabled when .venv lacks pyvenv.cfg -> refused fail-closed
            (checkout / ".venv" / "pyvenv.cfg").unlink()
            with (
                mock.patch.object(
                    wd, "_inspect_candidate_ignored_entries", return_value=([], [".venv"])
                ),
                mock.patch.object(wd, "controller") as mock_ctrl_nocfg,
                self.assertRaises(SystemExit) as ctx_nocfg,
            ):
                wd._ensure_reproducible_venv_registered(args_on, row)
            self.assertIn("pyvenv.cfg is missing", str(ctx_nocfg.exception))
            mock_ctrl_nocfg.assert_not_called()

            # Opt-in enabled with symlink .venv -> refused fail-closed
            shutil.rmtree(checkout / ".venv")
            outside = Path(td) / "outside-venv"
            outside.mkdir()
            (outside / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            (checkout / ".venv").symlink_to(outside)
            with (
                mock.patch.object(
                    wd, "_inspect_candidate_ignored_entries", return_value=([], [".venv"])
                ),
                mock.patch.object(wd, "controller") as mock_ctrl_sym,
                self.assertRaises(SystemExit) as ctx_sym,
            ):
                wd._ensure_reproducible_venv_registered(args_on, row)
            self.assertIn("non-symlink directory", str(ctx_sym.exception))
            mock_ctrl_sym.assert_not_called()

            # Opt-in enabled with valid Git-ignored .venv -> calls WC resource-register and verifies
            (checkout / ".venv").unlink()
            (checkout / ".venv").mkdir()
            (checkout / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            updated_row = {
                "path": str(checkout),
                "record_version": 3,
                "disposable_resources": [
                    {
                        "path": ".venv",
                        "kind": "python-venv",
                        "state": "registered",
                        "reproducible": True,
                        "teardown_policy": "on-release",
                    }
                ],
            }
            with (
                mock.patch.object(
                    wd, "_inspect_candidate_ignored_entries", return_value=([], [".venv"])
                ),
                mock.patch.object(wd, "controller", return_value={"code": "RESOURCE_REGISTERED"}) as mock_ctrl_ok,
                mock.patch.object(wd, "worktree", return_value=updated_row),
            ):
                out_row, meta = wd._ensure_reproducible_venv_registered(args_on, row)
            self.assertEqual(out_row["record_version"], 3)
            self.assertEqual(meta["status"], "registered")
            mock_ctrl_ok.assert_called_once_with(
                "resource-register",
                "--repo",
                "/repo",
                "--path",
                str(checkout),
                "--expected-record-version",
                "2",
                "--owner",
                "dev",
                "--resource-path",
                ".venv",
                "--kind",
                "python-venv",
                "--reproducible",
                "--creator",
                "dev",
                "--teardown-policy",
                "on-release",
            )

    def test_land_exit_codes_3_4_and_5(self) -> None:
        base_args = argparse.Namespace(
            repo="/repo",
            owner="dev",
            remote="origin",
            candidate_allocation="alloc-cand",
            tests_receipt_id=f"sha256:{HEX64_A}",
            tests_evidence_file="/evidence/tests.log",
            validation_evidence_id="ev-1",
            task_branch="feat/demo",
            mainline="main",
            reviewed_bounded_snapshot=None,
            register_reproducible_venv=False,
        )
        cand_row = {
            "allocation_id": "alloc-cand",
            "owner": "dev",
            "role": "integration",
            "path": "/cand",
            "record_version": 2,
            "base_commit": HEX40_A,
            "source_allocations": ["alloc-src"],
            "integration_intent_id": "intent-1",
        }
        lease = {
            "code": "PUBLICATION_LEASE_ACQUIRED",
            "lease_id": "lease-1",
            "target_ref": "refs/heads/main",
            "expected_main_oid": HEX40_A,
        }

        def make_status(run_id: str) -> dict:
            return {
                "repository": {
                    "repository_id": "repo-1",
                    "publication_remote": "origin",
                    "publication_lease": {
                        "repository_id": "repo-1",
                        "allocation_id": "alloc-cand",
                        "candidate_oid": HEX40_B,
                        "lease_id": "lease-1",
                        "run_id": run_id,
                        "remote": "origin",
                        "target_ref": "refs/heads/main",
                        "expected_main_oid": HEX40_A,
                    },
                }
            }

        def make_pub_receipt(run_id: str) -> dict:
            return {
                "repository_id": "repo-1",
                "allocation_id": "alloc-cand",
                "candidate_oid": HEX40_B,
                "lease_id": "lease-1",
                "run_id": run_id,
                "remote": "origin",
                "target_ref": "refs/heads/main",
                "expected_main_oid": HEX40_A,
                "record_id": f"git-finalizer-integration-lease-1-{HEX40_B}",
                "remote_verify": {"status": "verified", "oid": HEX40_B},
            }

        fixed_uuid = "00000000-0000-0000-0000-000000000001"
        run_id = f"deliver-{fixed_uuid}"

        # Exit 3: candidate CLEANUP_PENDING (IGNORED_CONTENT)
        done_pending = {
            "code": "PUBLICATION_COMPLETED",
            "receipt_id": "pub-1",
            "commit": HEX40_B,
            "candidate_release_status": "PUBLISHED",
            "cleanup": {"result": "CLEANUP_PENDING", "blocker": "IGNORED_CONTENT"},
            "source_release_trigger": {"created_intent_ids": [], "outcomes": []},
        }
        stdout_3 = io.StringIO()
        stderr_3 = io.StringIO()
        with (
            mock.patch.object(wd.uuid, "uuid4", return_value=fixed_uuid),
            mock.patch.object(wd, "worktree", side_effect=[cand_row, cand_row, cand_row, cand_row]),
            mock.patch.object(wd, "git", side_effect=[HEX40_B, "int/b"]),
            mock.patch.object(wd, "integration_intent_for", return_value={"base_main_oid": HEX40_A}),
            mock.patch.object(
                wd,
                "verify_branch_review",
                return_value=(f"snapshot-runner:{HEX64_A}", {"snapshot_id": HEX64_A}),
            ),
            mock.patch.object(wd, "controller", side_effect=[{"code": "OK"}, lease, done_pending]) as ctrl,
            mock.patch.object(wd, "status_of", return_value=make_status(run_id)),
            mock.patch.object(wd, "finalizer", return_value=make_pub_receipt(run_id)),
            redirect_stdout(stdout_3),
            redirect_stderr(stderr_3),
            self.assertRaises(SystemExit) as ctx_3,
        ):
            wd.land(base_args)
        self.assertEqual(ctx_3.exception.code, 3)
        validate_args = ctrl.call_args_list[0].args
        self.assertEqual(validate_args[validate_args.index("--tests-evidence-file") + 1], "/evidence/tests.log")
        rep3 = _parse_trailing_json(stdout_3.getvalue())
        self.assertEqual(rep3["overall_status"], "published_cleanup_pending")
        self.assertEqual(rep3["candidate_release"]["blocker"], "IGNORED_CONTENT")
        self.assertTrue(
            any("--publication-receipt-id pub-1" in cmd for cmd in rep3["candidate_release"]["recovery_commands"])
        )

        # Exit 4: candidate released, source worktree blocked by IGNORED_CONTENT (never passes --publication-receipt-id)
        done_released = {
            "code": "PUBLICATION_RELEASED",
            "receipt_id": "pub-2",
            "commit": HEX40_B,
            "candidate_release_status": "RELEASED",
            "cleanup": {"result": "RELEASED"},
            "source_release_trigger": {
                "outcomes": [{"allocation_id": "alloc-src", "result": "ELIGIBLE_MANUAL"}]
            },
        }
        src_row = {
            "allocation_id": "alloc-src",
            "owner": "dev",
            "lifecycle": "HANDOFF_READY",
            "path": "/src-wt",
            "record_version": 5,
            "disposable_resources": [],
        }
        stdout_4 = io.StringIO()
        stderr_4 = io.StringIO()
        with (
            mock.patch.object(wd.uuid, "uuid4", return_value=fixed_uuid),
            mock.patch.object(
                wd, "worktree", side_effect=[cand_row, cand_row, cand_row, None, src_row]
            ),
            mock.patch.object(wd, "git", side_effect=[HEX40_B, "int/b"]),
            mock.patch.object(wd, "integration_intent_for", return_value={"base_main_oid": HEX40_A}),
            mock.patch.object(
                wd,
                "verify_branch_review",
                return_value=(f"snapshot-runner:{HEX64_A}", {"snapshot_id": HEX64_A}),
            ),
            mock.patch.object(wd, "controller", side_effect=[{"code": "OK"}, lease, done_released]),
            mock.patch.object(wd, "status_of", return_value=make_status(run_id)),
            mock.patch.object(wd, "finalizer", return_value=make_pub_receipt(run_id)),
            mock.patch.object(
                wd,
                "controller_payload",
                return_value=(2, {"errors": [{"code": "IGNORED_CONTENT"}]}, ""),
            ) as mock_cp,
            redirect_stdout(stdout_4),
            redirect_stderr(stderr_4),
            self.assertRaises(SystemExit) as ctx_4,
        ):
            wd.land(base_args)
        self.assertEqual(ctx_4.exception.code, 4)
        self.assertNotIn("--publication-receipt-id", mock_cp.call_args.args)
        rep4 = _parse_trailing_json(stdout_4.getvalue())
        self.assertEqual(rep4["overall_status"], "published_source_cleanup_pending")
        self.assertEqual(rep4["source_release"]["sources"][0]["blocker"], "IGNORED_CONTENT")

        # Exit 5: candidate + source released, branch retirement plan not ready
        stdout_5 = io.StringIO()
        stderr_5 = io.StringIO()
        with (
            mock.patch.object(wd.uuid, "uuid4", return_value=fixed_uuid),
            mock.patch.object(
                wd, "worktree", side_effect=[cand_row, cand_row, cand_row, None, None]
            ),
            mock.patch.object(wd, "git", side_effect=[HEX40_B, "int/b"]),
            mock.patch.object(wd, "integration_intent_for", return_value={"base_main_oid": HEX40_A}),
            mock.patch.object(
                wd,
                "verify_branch_review",
                return_value=(f"snapshot-runner:{HEX64_A}", {"snapshot_id": HEX64_A}),
            ),
            mock.patch.object(wd, "controller", side_effect=[{"code": "OK"}, lease, done_released]),
            mock.patch.object(wd, "status_of", return_value=make_status(run_id)),
            mock.patch.object(wd, "finalizer", return_value=make_pub_receipt(run_id)),
            mock.patch.object(
                wd,
                "controller_payload",
                return_value=(2, {"decision": {"code": "BRANCH_NOT_INTEGRATED"}, "errors": [{"code": "BLOCKED"}]}, ""),
            ),
            redirect_stdout(stdout_5),
            redirect_stderr(stderr_5),
            self.assertRaises(SystemExit) as ctx_5,
        ):
            wd.land(base_args)
        self.assertEqual(ctx_5.exception.code, 5)
        rep5 = _parse_trailing_json(stdout_5.getvalue())
        self.assertEqual(rep5["overall_status"], "published_branch_retirement_incomplete")

        # NEEDS_REPREPARE returned by lease-acquire with exit 0 -> clean fail-closed refusal
        lease_stale = {
            "code": "NEEDS_REPREPARE",
            "reason": "origin/main changed after preparation",
            "record_version": 4,
        }
        with (
            mock.patch.object(wd, "worktree", side_effect=[cand_row, cand_row]),
            mock.patch.object(wd, "git", side_effect=[HEX40_B, "int/b"]),
            mock.patch.object(wd, "integration_intent_for", return_value={"base_main_oid": HEX40_A}),
            mock.patch.object(
                wd,
                "verify_branch_review",
                return_value=(f"snapshot-runner:{HEX64_A}", {"snapshot_id": HEX64_A}),
            ),
            mock.patch.object(wd, "controller", side_effect=[{"code": "OK"}, lease_stale]),
            self.assertRaises(SystemExit) as ctx_stale,
        ):
            wd.land(base_args)
        self.assertIn("NEEDS_REPREPARE", str(ctx_stale.exception))
        self.assertIn("integration-refresh", str(ctx_stale.exception))


_HAS_REAL_TOOLS = all(
    shutil.which(cmd) is not None
    for cmd in ("worktree-controller", "worktree-session", "snapshot-runner", "git-finalize")
)


@unittest.skipUnless(
    _HAS_REAL_TOOLS and os.name == "posix" and os.geteuid() != 0,
    "requires installed worktree-controller, worktree-session, snapshot-runner, and git-finalize",
)
class RealToolWcDeliverE2ETests(unittest.TestCase):
    """End-to-end regressions against real WC + SR + GF with verify_candidate_snapshot=true."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wc-deliver-e2e-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.fake_home = self.base / "home"
        self.fake_home.mkdir(mode=0o700)
        self.fake_home.chmod(0o700)
        state_home = self.base / "state"
        state_home.mkdir(mode=0o700)
        state_home.chmod(0o700)
        data_home = self.base / "data"
        data_home.mkdir(mode=0o700)
        data_home.chmod(0o700)
        real_wc_active = Path.home() / ".local/share/worktree-controller/active"
        if real_wc_active.exists():
            fake_wc_active = self.fake_home / ".local/share/worktree-controller/active"
            fake_wc_active.parent.mkdir(parents=True, exist_ok=True)
            fake_wc_active.symlink_to(real_wc_active.resolve())
        self.remote = self.base / "origin.git"
        self.repo = self.base / "repo"
        self.env = _clean_git_env(
            {
                "HOME": str(self.fake_home),
                "XDG_STATE_HOME": str(state_home),
                "XDG_DATA_HOME": str(data_home),
            }
        )
        self.wrapper = str(ROOT / "wc-deliver")
        self.gf = str(Path(shutil.which("git-finalize") or "").resolve())

        subprocess.run(
            ["git", "init", "--quiet", "--bare", "--initial-branch=main", str(self.remote)],
            env=self.env,
            check=True,
        )
        subprocess.run(
            ["git", "init", "--quiet", "--initial-branch=main", str(self.repo)],
            env=self.env,
            check=True,
        )
        _git(self.repo, "config", "user.name", "Deliver Tester", env=self.env)
        _git(self.repo, "config", "user.email", "tester@example.invalid", env=self.env)
        (self.repo / ".gitignore").write_text(".venv/\n*.tmp\n", encoding="utf-8")
        (self.repo / "README.md").write_text("# Demo Repo\n", encoding="utf-8")
        (self.repo / "pyproject.toml").write_text(
            '[project]\nname = "demo-repo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\n',
            encoding="utf-8",
        )
        (self.repo / "uv.lock").write_text(
            'version = 1\nrevision = 3\nrequires-python = ">=3.12"\n',
            encoding="utf-8",
        )
        (self.repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        (self.repo / ".agents").mkdir(parents=True)
        (self.repo / ".agents" / "worktree-policy.toml").write_text(
            "\n".join(
                [
                    "schema_version = 5",
                    "",
                    "[limits]",
                    "normal_limit = 4",
                    "hard_limit = 7",
                    "",
                    "[canonical]",
                    "protected = true",
                    'allowed_roles = ["canonical", "control-plane", "publication", "verification"]',
                    "",
                    "[slots]",
                    "integration_prepare_limit = 1",
                    "feature_or_audit = 2",
                    "emergency = 1",
                    "recovery_reserve = 1",
                    "retained = 1",
                    "",
                    "[publication]",
                    "main_publish_limit = 1",
                    'remote = "origin"',
                    'branch = "main"',
                    "",
                    "[release]",
                    "automatic_feature_audit = false",
                    "automatic_integration_continuation = false",
                    "preserved_auto_release = false",
                    "intent_ttl_seconds = 3600",
                    "",
                    "[review]",
                    "stale_warning_days = 7",
                    "verify_candidate_snapshot = true",
                    "",
                    "[authority]",
                    "require_adoption = true",
                    "require_task_key = true",
                    "require_authority_key = true",
                    "unique_active_feature_authority = true",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        _git(
            self.repo,
            "add",
            "--",
            ".gitignore",
            "README.md",
            "pyproject.toml",
            "uv.lock",
            "app.py",
            ".agents/worktree-policy.toml",
            env=self.env,
        )
        _git(self.repo, "commit", "-qm", "initial commit", env=self.env)
        _git(self.repo, "remote", "add", "origin", str(self.remote), env=self.env)
        _git(self.repo, "push", "-q", "-u", "origin", "main", env=self.env)

        self._wc(
            "adopt",
            "--repo",
            str(self.repo),
            "--path",
            str(self.repo),
            "--task-key",
            "repo-control",
            "--authority-key",
            "repo-control",
            "--module",
            "control",
            "--role",
            "control-plane",
            "--owner",
            "control-owner",
            "--lifecycle",
            "ACTIVE",
        )

    def _wc(self, *args: str, check: bool = True) -> tuple[int, dict]:
        res = subprocess.run(
            ["worktree-controller", *args, "--json"],
            cwd=str(self.base),
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )
        if check and res.returncode != 0:
            self.fail(f"worktree-controller {args[0]} failed ({res.returncode}): {res.stdout}\n{res.stderr}")
        payload = json.loads(res.stdout) if res.stdout.strip() else {}
        return res.returncode, payload

    def _deliver(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.wrapper, "--repo", str(self.repo), "--owner", "dev-e2e", *args],
            cwd=str(self.base),
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _acquire_and_commit(
        self, task_key: str, branch: str, files: dict[str, str], message: str
    ) -> tuple[Path, str]:
        _, acq = self._wc(
            "acquire",
            "--repo",
            str(self.repo),
            "--task-key",
            task_key,
            "--authority-key",
            task_key,
            "--module",
            "core",
            "--role",
            "feature",
            "--owner",
            "dev-e2e",
            "--branch",
            branch,
            "--base-ref",
            "origin/main",
            *[arg for rel in files for arg in ("--scope", rel)],
        )
        wt = Path(acq["decision"]["path"])
        for rel, content in files.items():
            target = wt / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        res = subprocess.run(
            [
                self.gf,
                "--mode",
                "commit-only",
                "--summary",
                "--repo",
                str(wt),
                "--message",
                message,
                "--",
                *files.keys(),
            ],
            cwd=str(self.base),
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return wt, _git(wt, "rev-parse", "HEAD", env=self.env)

    def test_e2e_happy_path_and_resume_publish_and_divergence_refusal(self) -> None:
        wt, head1 = self._acquire_and_commit(
            "t-happy", "feat/happy", {"app.py": "VALUE = 2\n"}, "feat: update app"
        )
        # First push via --publish-existing-branch
        res1 = subprocess.run(
            [
                self.gf,
                "--publish-existing-branch",
                head1,
                "--remote",
                "origin",
                "--remote-branch",
                "feat/happy",
                "--repo",
                str(wt),
                "--summary",
            ],
            cwd=str(self.base),
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res1.returncode, 0, res1.stdout + res1.stderr)

        # Second local commit ahead of origin/feat/happy -> submit uses --resume-publish
        (wt / "app.py").write_text("VALUE = 3\n", encoding="utf-8")
        res2 = subprocess.run(
            [
                self.gf,
                "--mode",
                "commit-only",
                "--summary",
                "--repo",
                str(wt),
                "--message",
                "feat: second commit",
                "--",
                "app.py",
            ],
            cwd=str(self.base),
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)

        sub = self._deliver(
            "submit", "--path", str(wt), "--module", "core", "--client-id", "test", "--session-id", "s1"
        )
        self.assertEqual(sub.returncode, 0, sub.stdout + sub.stderr)
        self.assertIn("git-finalize (resume): success", sub.stdout)
        sub_json = _parse_trailing_json(sub.stdout)

        landed = self._deliver(
            "land",
            "--candidate-allocation",
            sub_json["candidate_allocation"],
            "--tests-receipt-id",
            "tests-happy",
            "--validation-evidence-id",
            "ev-happy",
            "--task-branch",
            "feat/happy",
        )
        self.assertEqual(landed.returncode, 0, landed.stdout + landed.stderr)
        land_json = _parse_trailing_json(landed.stdout)
        self.assertEqual(land_json["overall_status"], "closed")
        self.assertEqual(land_json["snapshot"]["coverage"], "complete")
        self.assertEqual(land_json["branch_retirement"]["status"], "retired")

        # Refresh canonical main and test diverged branch refusal
        self._wc("canonical-refresh", "--repo", str(self.repo))
        wt_div, _ = self._acquire_and_commit(
            "t-div", "feat/div", {"app.py": "VALUE = 4\n"}, "feat: local diverge"
        )
        # Advance remote branch independently from a separate clone
        other = self.base / "other-clone"
        subprocess.run(["git", "clone", "-q", str(self.remote), str(other)], env=self.env, check=True)
        _git(other, "config", "user.name", "Other", env=self.env)
        _git(other, "config", "user.email", "other@example.invalid", env=self.env)
        _git(other, "checkout", "-qb", "feat/div", env=self.env)
        (other / "app.py").write_text("VALUE = 99\n", encoding="utf-8")
        _git(other, "add", "--", "app.py", env=self.env)
        _git(other, "commit", "-qm", "other commit", env=self.env)
        _git(other, "push", "-q", "origin", "feat/div", env=self.env)
        _git(wt_div, "fetch", "-q", "origin", "feat/div", env=self.env)
        _git(wt_div, "config", "branch.feat/div.remote", "origin", env=self.env)
        _git(wt_div, "config", "branch.feat/div.merge", "refs/heads/feat/div", env=self.env)

        div_res = self._deliver(
            "submit", "--path", str(wt_div), "--module", "core", "--client-id", "test", "--session-id", "s2"
        )
        self.assertNotEqual(div_res.returncode, 0)
        self.assertIn("refusing force-push", div_res.stderr)

    def _make_reproducible_venv(self, checkout: Path) -> Path:
        venv_dir = checkout / ".venv"
        subprocess.run(
            [sys.executable, "-m", "venv", "--without-pip", str(venv_dir)],
            env=self.env,
            check=True,
        )
        (venv_dir / "CACHEDIR.TAG").write_text(
            "Signature: 8a477f597d28d172789f06886806bc55\n"
            "# Created by wc-deliver E2E test.\n",
            encoding="utf-8",
        )
        return venv_dir

    def test_e2e_venv_default_exit_3_and_opt_in_register_reproducible_venv(self) -> None:
        # 1. Default behavior: unregistered .venv blocks release with exit 3 and keeps .venv intact
        wt1, _ = self._acquire_and_commit(
            "t-venv-def", "feat/venv-def", {"app.py": "VALUE = 10\n"}, "feat: venv default"
        )
        sub1 = self._deliver(
            "submit", "--path", str(wt1), "--module", "core", "--client-id", "test", "--session-id", "s3"
        )
        self.assertEqual(sub1.returncode, 0, sub1.stdout + sub1.stderr)
        sub1_json = _parse_trailing_json(sub1.stdout)
        cand1 = Path(sub1_json["candidate_path"])
        self._make_reproducible_venv(cand1)

        land1 = self._deliver(
            "land",
            "--candidate-allocation",
            sub1_json["candidate_allocation"],
            "--tests-receipt-id",
            "tests-v1",
            "--validation-evidence-id",
            "ev-v1",
            "--task-branch",
            "feat/venv-def",
        )
        self.assertEqual(land1.returncode, 3, land1.stdout + land1.stderr)
        rep1 = _parse_trailing_json(land1.stdout)
        self.assertEqual(rep1["overall_status"], "published_cleanup_pending")
        self.assertEqual(rep1["candidate_release"]["blocker"], "IGNORED_CONTENT")
        self.assertTrue((cand1 / ".venv" / "pyvenv.cfg").is_file())

        # Recover cleanly using the reported receipt_id + resource-register + release
        pub_id = rep1["publication"]["receipt_id"]
        rv = rep1["candidate_release"]["record_version"]
        self._wc(
            "resource-register",
            "--repo",
            str(self.repo),
            "--path",
            str(cand1),
            "--expected-record-version",
            str(rv),
            "--owner",
            "dev-e2e",
            "--resource-path",
            ".venv",
            "--kind",
            "python-venv",
            "--reproducible",
            "--creator",
            "dev-e2e",
            "--teardown-policy",
            "on-release",
        )
        self._wc(
            "release",
            "--repo",
            str(self.repo),
            "--path",
            str(cand1),
            "--expected-record-version",
            str(rv + 1),
            "--publication-receipt-id",
            pub_id,
            "--teardown-reproducible-venv",
        )
        # Release source worktree and refresh canonical main
        _, status = self._wc("status", "--repo", str(self.repo))
        for row in status["worktrees"]:
            if row["path"] == str(wt1):
                self._wc(
                    "release",
                    "--repo",
                    str(self.repo),
                    "--path",
                    str(wt1),
                    "--expected-record-version",
                    str(row["record_version"]),
                    "--owner-release",
                    "dev-e2e",
                )
        self._wc("canonical-refresh", "--repo", str(self.repo))

        # 2. Opt-in --register-reproducible-venv: refuses if extra ignored file exists, succeeds with only .venv
        wt2, _ = self._acquire_and_commit(
            "t-venv-opt", "feat/venv-opt", {"app.py": "VALUE = 11\n"}, "feat: venv opt-in"
        )
        sub2 = self._deliver(
            "submit", "--path", str(wt2), "--module", "core", "--client-id", "test", "--session-id", "s4"
        )
        self.assertEqual(sub2.returncode, 0, sub2.stdout + sub2.stderr)
        sub2_json = _parse_trailing_json(sub2.stdout)
        cand2 = Path(sub2_json["candidate_path"])
        self._make_reproducible_venv(cand2)
        (cand2 / "extra.tmp").write_text("unknown ignored file\n", encoding="utf-8")

        refused = self._deliver(
            "land",
            "--candidate-allocation",
            sub2_json["candidate_allocation"],
            "--tests-receipt-id",
            "tests-v2",
            "--validation-evidence-id",
            "ev-v2",
            "--task-branch",
            "feat/venv-opt",
            "--register-reproducible-venv",
        )
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("unclassified ignored paths besides .venv", refused.stderr)
        self.assertTrue((cand2 / "extra.tmp").is_file())

        # Remove unknown file -> opt-in registration closes cleanly in one pass (exit 0)
        (cand2 / "extra.tmp").unlink()
        land2 = self._deliver(
            "land",
            "--candidate-allocation",
            sub2_json["candidate_allocation"],
            "--tests-receipt-id",
            "tests-v2",
            "--validation-evidence-id",
            "ev-v2",
            "--task-branch",
            "feat/venv-opt",
            "--register-reproducible-venv",
        )
        self.assertEqual(land2.returncode, 0, land2.stdout + land2.stderr)
        rep2 = _parse_trailing_json(land2.stdout)
        self.assertEqual(rep2["overall_status"], "closed")
        self.assertEqual(rep2["reproducible_venv"]["status"], "registered")
        self.assertFalse(cand2.exists())

    def test_e2e_baseline_lag_and_bounded_snapshot_refusal_then_explicit_override(self) -> None:
        # Advance origin/main via a separate clone so canonical local main lags base_main_oid
        other = self.base / "other-main"
        subprocess.run(["git", "clone", "-q", str(self.remote), str(other)], env=self.env, check=True)
        _git(other, "config", "user.name", "Other", env=self.env)
        _git(other, "config", "user.email", "other@example.invalid", env=self.env)
        (other / "README.md").write_text("# Demo Repo v2\n", encoding="utf-8")
        _git(other, "add", "--", "README.md", env=self.env)
        _git(other, "commit", "-qm", "upstream advance", env=self.env)
        _git(other, "push", "-q", "origin", "main", env=self.env)
        _git(self.repo, "fetch", "-q", "origin", "main", env=self.env)

        # Create a large >260 KiB .py file to trigger Snapshot Runner file_limit truncation
        big_lines = [f"VAL_{i:05d} = {i}  # padding-line-for-truncation-test\n" for i in range(6000)]
        wt, _ = self._acquire_and_commit(
            "t-bounded", "feat/bounded", {"big_module.py": "".join(big_lines)}, "feat: large module"
        )
        sub = self._deliver(
            "submit", "--path", str(wt), "--module", "core", "--client-id", "test", "--session-id", "s5"
        )
        self.assertEqual(sub.returncode, 0, sub.stdout + sub.stderr)
        sub_json = _parse_trailing_json(sub.stdout)

        # 1. Local canonical main lags candidate base_main_oid -> intercepted before SR runs
        lag_res = self._deliver(
            "land",
            "--candidate-allocation",
            sub_json["candidate_allocation"],
            "--tests-receipt-id",
            "tests-b1",
            "--validation-evidence-id",
            "ev-b1",
            "--task-branch",
            "feat/bounded",
        )
        self.assertNotEqual(lag_res.returncode, 0)
        self.assertIn("canonical-refresh", lag_res.stderr)

        # 2. Refresh canonical main -> now SR detects file_limit truncation -> default refusal with gap report
        self._wc("canonical-refresh", "--repo", str(self.repo))
        bounded_refusal = self._deliver(
            "land",
            "--candidate-allocation",
            sub_json["candidate_allocation"],
            "--tests-receipt-id",
            "tests-b1",
            "--validation-evidence-id",
            "ev-b1",
            "--task-branch",
            "feat/bounded",
        )
        self.assertNotEqual(bounded_refusal.returncode, 0)
        gap_payload = _parse_trailing_json(bounded_refusal.stderr)
        self.assertEqual(gap_payload["error"], "SNAPSHOT_COVERAGE_INCOMPLETE")
        snap_id = gap_payload["snapshot_id"]
        self.assertEqual(len(snap_id), 64)

        # 3. After explicit review, pass --reviewed-bounded-snapshot -> passes WC verify_candidate_snapshot=true!
        bounded_ok = self._deliver(
            "land",
            "--candidate-allocation",
            sub_json["candidate_allocation"],
            "--tests-receipt-id",
            "tests-b1",
            "--validation-evidence-id",
            "ev-b1",
            "--task-branch",
            "feat/bounded",
            "--reviewed-bounded-snapshot",
            snap_id,
        )
        self.assertEqual(bounded_ok.returncode, 0, bounded_ok.stdout + bounded_ok.stderr)
        rep = _parse_trailing_json(bounded_ok.stdout)
        self.assertEqual(rep["overall_status"], "closed")
        self.assertEqual(rep["snapshot"]["coverage"], "bounded_explicitly_reviewed")
        self.assertEqual(rep["snapshot"]["reference"], f"snapshot-runner:bounded:{snap_id}")


if __name__ == "__main__":
    unittest.main()
