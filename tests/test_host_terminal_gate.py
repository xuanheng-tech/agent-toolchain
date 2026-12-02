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

from agent_toolchain import artifact_delivery as ad  # noqa: E402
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
