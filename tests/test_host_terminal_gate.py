"""Host-only verbs refuse callers that run inside a user namespace or under an agent client."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from test_research_workspace import _FakeRclone

from agent_toolchain import artifact_delivery as ad  # noqa: E402
from agent_toolchain import codex_acceptance  # noqa: E402
from agent_toolchain import research_jobs as rj  # noqa: E402
from agent_toolchain import research_workspace as rw  # noqa: E402

_INITIAL_MAP = "         0          0 4294967295\n"
_FLOOR_MAP = "      1000       1000          1\n"


def _ancestor(pid: int, exe: str, cmdline: tuple[str, ...] = ()) -> dict[str, object]:
    return {
        "pid": pid,
        "boot_id": "boot-test",
        "start_ticks": 1000 + pid,
        "state": "S",
        "exe_realpath": exe,
        "cmdline": cmdline,
    }


_TERMINAL_LINEAGE = [_ancestor(300, "/usr/bin/python3.12"), _ancestor(200, "/usr/bin/bash"), _ancestor(1, "/usr/lib/systemd/systemd")]
_AGENT_LINEAGE = [_ancestor(300, "/usr/bin/python3.12"), _ancestor(200, "/usr/bin/bash"), _ancestor(150, "/opt/agents/codex"), _ancestor(1, "/usr/lib/systemd/systemd")]


class HostTerminalGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        cgroup = Path(self._tmp.name) / "cgroup"
        cgroup.write_text("0::/user.slice/terminal.scope\n")
        self.cgroup = cgroup
        self.enterContext(mock.patch.object(ad, "_CGROUP_PATH", cgroup))
        self.uid_map = Path(self._tmp.name) / "uid_map"
        patcher = mock.patch.object(ad, "_UID_MAP_PATH", self.uid_map)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _lineage(self, lineage: list[dict[str, object]]) -> mock._patch:  # type: ignore[type-arg]
        return mock.patch.object(rw, "collect_ancestor_lineage", return_value=lineage)

    def test_plain_host_terminal_is_admitted(self) -> None:
        self.uid_map.write_text(_INITIAL_MAP, encoding="ascii")
        with self._lineage(_TERMINAL_LINEAGE):
            self.assertIsNone(ad.host_terminal_violation())

    def test_user_namespace_is_refused_even_for_request_bound_execution(self) -> None:
        self.uid_map.write_text(_FLOOR_MAP, encoding="ascii")
        with self._lineage(_TERMINAL_LINEAGE):
            for bound in (False, True):
                violation = ad.host_terminal_violation(agent_request_bound=bound)
                self.assertIsNotNone(violation)
                self.assertIn("user namespace", str(violation))

    def test_detached_child_is_not_a_host_terminal(self) -> None:
        self.uid_map.write_text(_INITIAL_MAP)
        self.cgroup.write_text("0::/user.slice/app.slice/agent-child-task.service/worker\n")
        with self._lineage(_TERMINAL_LINEAGE):
            self.assertIn("agent-child", ad.host_terminal_violation())
            self.assertIsNone(ad.host_terminal_violation(agent_request_bound=True))

    def test_unreadable_uid_map_is_refused(self) -> None:
        with self._lineage(_TERMINAL_LINEAGE):
            self.assertIn("cannot read", str(ad.host_terminal_violation()))

    def test_agent_ancestry_is_refused_unless_request_bound(self) -> None:
        self.uid_map.write_text(_INITIAL_MAP, encoding="ascii")
        with self._lineage(_AGENT_LINEAGE):
            violation = ad.host_terminal_violation()
            self.assertIn("'codex'", str(violation))
            self.assertIsNone(ad.host_terminal_violation(agent_request_bound=True))

    def test_host_agent_can_register_read_grant_and_install_fixed_dispatcher(self) -> None:
        home = Path(self._tmp.name)
        storage = rw.StorageConfig(state_root=home / "sessions", rclone_runner=_FakeRclone())
        gov = ad.GovernanceConfig(governance_root=home / "gov", storage=storage)
        jobs = rj.JobStorageConfig(state_root=home / "jobs", staging_root=home / "staging", ws_config=storage)
        bin_dir = home / ".local" / "bin"
        bin_dir.mkdir(parents=True)
        for name in ("research-workspace", "agent-session"):
            (bin_dir / name).touch(mode=0o700)
        self.uid_map.write_text(_INITIAL_MAP)
        with self._lineage(_AGENT_LINEAGE), mock.patch.object(Path, "home", return_value=home):
            options = {"grant_id": "read-probe", "prefix": "gdrive:team", "folder_id": "folder_id_team_parent"}
            ad.register_drive_grant(gov, access="read", **options)
            grant = ad.load_and_verify_drive_grant(gov, "read-probe", access="read")
            self.assertEqual(grant["grant"]["access"], "read")
            rj.install_job_dispatcher(jobs, enable=False)
            self.assertTrue((home / ".config/systemd/user/agent-toolchain-drive-fetch.service").is_file())
            with self.assertRaises(ad.GovernanceError) as write:
                ad.register_drive_grant(gov, access="write", **options)
            self.assertEqual(write.exception.code, "UNTRUSTED_CALLER_CONTEXT")
            with self.assertRaises(rj.JobError) as override:
                rj.install_job_dispatcher(jobs, rw_bin=bin_dir / "custom", enable=False)
            self.assertEqual(override.exception.code, "POLICY_ADMIN_FORBIDDEN")
            self.uid_map.write_text(_FLOOR_MAP)
            with self.assertRaises(ad.GovernanceError) as floor:
                ad.register_drive_grant(gov, access="read", **options)
            self.assertIn("user namespace", floor.exception.reason)
            with self.assertRaises(rj.JobError) as installer:
                rj.install_job_dispatcher(jobs, enable=False)
            self.assertIn("user namespace", installer.exception.reason)

    def test_ordinary_host_agent_can_register_and_revoke_research_policy(self) -> None:
        home = Path(self._tmp.name)
        jobs = rj.JobStorageConfig(
            state_root=home / "jobs",
            staging_root=home / "staging",
            ws_config=rw.StorageConfig(state_root=home / "sessions"),
        )
        self.uid_map.write_text(_INITIAL_MAP)
        policy = {"policy_id": "host-agent-test", "allowed_clients": ["agy"]}
        with self._lineage(_AGENT_LINEAGE):
            created = rj.register_policy(jobs, policy)
            self.assertEqual(created["policy"]["status"], "ACTIVE")
            revoked = rj.revoke_policy(jobs, "host-agent-test", reason="test complete")
            self.assertEqual(revoked["policy"]["status"], "REVOKED")

    def test_host_agent_permission_preserves_forbidden_provider_denial(self) -> None:
        self.uid_map.write_text(_INITIAL_MAP)
        ancestors = [*_AGENT_LINEAGE[:-1], _ancestor(100, "/opt/agents/qoder-cn"), _AGENT_LINEAGE[-1]]
        with self._lineage(ancestors):
            self.assertIn("forbidden client", ad.host_terminal_violation(allow_agent_ancestor=True))

    def test_research_admin_verbs_keep_guarded_caller_checks(self) -> None:
        home = Path(self._tmp.name)
        storage = rw.StorageConfig(state_root=home / "sessions")
        jobs = rj.JobStorageConfig(state_root=home / "jobs", staging_root=home / "staging", ws_config=storage)
        governance = ad.GovernanceConfig(governance_root=home / "gov", storage=storage)
        for uid_map, group, mode in (
            (_FLOOR_MAP, "terminal.scope", None),
            (_INITIAL_MAP, "agent-child-probe.service", None),
            (_INITIAL_MAP, "terminal.scope", "canonical-readonly"),
            (_INITIAL_MAP, "terminal.scope", "research-workspace"),
        ):
            with self.subTest(uid_map=uid_map, group=group, mode=mode):
                self.uid_map.write_text(uid_map)
                self.cgroup.write_text(f"0::/user.slice/{group}\n")
                session = {"session_id": "probe", "session_mode": mode} if mode else None
                with self._lineage(_AGENT_LINEAGE), mock.patch.object(rw, "find_matching_ancestor_session", return_value=session):
                    for operation in (
                        lambda: rj.register_policy(jobs, {"policy_id": "probe"}),
                        lambda: rj.revoke_policy(jobs, "probe"),
                    ):
                        with self.assertRaises(rj.JobError) as refused:
                            operation()
                        self.assertIn(refused.exception.code, ("POLICY_ADMIN_FORBIDDEN", "NESTED_JOB_FORBIDDEN"))
                    with self.assertRaises(ad.GovernanceError) as blocked:
                        codex_acceptance.run(governance, "probe", "fixture")
                    self.assertEqual(blocked.exception.code, "UNTRUSTED_CALLER_CONTEXT")
        self.assertFalse(jobs.state_root.exists())
        self.assertFalse(governance.governance_root.exists())

    def test_trusted_host_caller_raises_structured_refusal(self) -> None:
        self.uid_map.write_text(_INITIAL_MAP, encoding="ascii")
        config = ad.GovernanceConfig(
            governance_root=Path(self._tmp.name) / "gov",
            storage=rw.StorageConfig(state_root=Path(self._tmp.name) / "rw"),
        )
        with self._lineage(_AGENT_LINEAGE), self.assertRaises(ad.GovernanceError) as ctx:
            ad.execute_delivery(config, delivery_id="probe-delivery")
        self.assertEqual(ctx.exception.code, "UNTRUSTED_CALLER_CONTEXT")
        self.assertEqual(ctx.exception.recovery_state, "REQUIRES_HOST_TRUSTED_ENTRYPOINT")

    def test_request_bound_execution_admits_plain_agent_but_not_floor(self) -> None:
        config = ad.GovernanceConfig(
            governance_root=Path(self._tmp.name) / "gov",
            storage=rw.StorageConfig(state_root=Path(self._tmp.name) / "rw"),
        )
        with self._lineage(_AGENT_LINEAGE), mock.patch.object(
            ad, "_execute_delivery", return_value={"ok": True}
        ) as inner:
            self.uid_map.write_text(_INITIAL_MAP, encoding="ascii")
            self.assertEqual(
                ad._execute_request_bound_delivery(config, delivery_id="probe-delivery", dry_run=True),
                {"ok": True},
            )
            inner.assert_called_once()
            self.uid_map.write_text(_FLOOR_MAP, encoding="ascii")
            with self.assertRaises(ad.GovernanceError) as ctx:
                ad._execute_request_bound_delivery(config, delivery_id="probe-delivery", dry_run=True)
        self.assertEqual(ctx.exception.code, "UNTRUSTED_CALLER_CONTEXT")

    def test_research_job_admin_entrypoints_refuse_agent_callers(self) -> None:
        self.uid_map.write_text(_INITIAL_MAP, encoding="ascii")
        config = rj.JobStorageConfig(
            state_root=Path(self._tmp.name) / "jobs",
            staging_root=Path(self._tmp.name) / "staging",
            ws_config=rw.StorageConfig(state_root=Path(self._tmp.name) / "rw"),
        )
        with mock.patch.dict("os.environ", {}, clear=False) as env, self._lineage(_AGENT_LINEAGE):
            env.pop("RESEARCH_WORKSPACE_ID", None)
            env.pop("RESEARCH_WORKSPACE_MODE", None)
            with self.assertRaises(rj.JobError) as ctx:
                rj.dispatch_pending_jobs(config)
        self.assertEqual(ctx.exception.code, "POLICY_ADMIN_FORBIDDEN")
        self.assertIn("'codex'", ctx.exception.reason)


if __name__ == "__main__":
    unittest.main()
