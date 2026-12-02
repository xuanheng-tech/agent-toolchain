"""Host-only, single-use native Codex Research Workspace acceptance attempt."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import secrets
import shutil
import tempfile
from typing import Any

from . import artifact_delivery as delivery
from . import client_adapters as adapters
from . import codex_probe
from . import research_workspace as rw


def _record_attempt(root: Path, attempt: dict[str, Any]) -> None:
    path = root / "acceptance-receipts.json"
    with rw._file_lock(root / "acceptance-receipts.lock"):
        receipt = (
            rw._read_json_safe(path)
            if path.exists() or path.is_symlink()
            else {"schema_version": 1}
        )
        clients = receipt.setdefault("clients", {})
        if receipt.get("schema_version") != 1 or not isinstance(clients, dict):
            raise rw.WorkspaceError("INVALID_ACCEPTANCE_RECEIPT", str(path))
        codex = clients.setdefault("codex", {})
        if not isinstance(codex, dict) or not isinstance(codex.get("verified_modes", []), list):
            raise rw.WorkspaceError("INVALID_ACCEPTANCE_RECEIPT", "invalid clients.codex")
        # Keep unrelated modes and the legacy AGY receipt. The offline fixture does not
        # establish fail-closed production enforcement or authenticated model transport.
        modes = [mode for mode in codex.get("verified_modes", []) if mode != "research-workspace"]
        codex.update(
            verified_modes=modes,
            e2e_verified=bool(modes) and codex.get("e2e_verified") is True,
            research_workspace_attempt=attempt,
        )
        rw._atomic_write_json(path, receipt)


def run(config: delivery.GovernanceConfig, run_id: str, grant_id: str) -> dict[str, Any]:
    delivery._ensure_trusted_host_caller(config)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", run_id):
        raise rw.WorkspaceError(
            "INVALID_ACCEPTANCE_ID", "use 1-32 lowercase letters, digits or hyphens"
        )
    wid = f"codex-accept-{run_id}"
    executable = shutil.which("codex")
    if not executable or not Path(executable).resolve().is_relative_to("/usr"):
        raise rw.WorkspaceError("CLIENT_BIN_UNAVAILABLE", "install the native Codex CLI under /usr")
    grant = delivery.load_and_verify_drive_grant(config, grant_id, access="write")["grant"]
    destination = f"{grant['remote']}{grant['allowed_prefix']}/{wid}"
    source = config.storage.data_root / wid / "work" / "artifact.txt"
    challenge = ("Codex Research Workspace acceptance " + secrets.token_hex(16) + "\n").encode()
    digest = hashlib.sha256(challenge).hexdigest()
    delivery._enforce_drive_grant_constraints(
        config,
        grant_id=grant_id,
        grant_dict=grant,
        principal_type="research_workspace",
        client_id="codex",
        source_mode="research-workspace",
        admitted_task_id=wid,
        source_files=[{"source_path": str(source), "bytes": len(challenge), "sha256": digest}],
    )
    with tempfile.TemporaryDirectory(prefix="at-codex-acceptance-") as temp:
        fixture = Path(temp) / "input"
        fixture.write_bytes(challenge)
        probe = Path(temp) / "probe.py"
        shutil.copyfile(codex_probe.__file__, probe)
        # Registration reserves the ID atomically. Replays cannot attach to an existing workspace.
        registration = rw.register_workspace(
            config=config.storage,
            workspace_id=wid,
            client_id="codex",
            network_profile="offline",
            require_new_root=True,
            readonly_files=[f"input={fixture}", f"probe.py={probe}"],
        )
    work = Path(registration["workspace"]["work_dir"])
    attempt: dict[str, Any] = {
        "run_id": run_id,
        "workspace_id": wid,
        "tool_version": rw.TOOL_VERSION,
        "status": "pending_acceptance",
        "reason": adapters.CODEX_GUARD_LIMIT,
        "model_transport": "offline_scripted_responses",
        "authenticated_model_egress": "not_run",
        "scenarios": dict.fromkeys([*codex_probe._cases(), "artifact_delivery"], "not_run"),
    }
    try:
        rc, _ = rw.execute_in_workspace(
            config.storage,
            wid,
            ["/usr/bin/python3", "-I", "/work/readonly/probe.py", str(Path(executable).resolve())],
            session_id=wid,
            run_id=wid,
            timeout_seconds=150,
        )
        attempt["runner_exit_code"] = rc
        report_path = work / "probe.json"
        if report_path.exists():
            report = rw._read_json_safe(report_path, require_mode_0600=False)
            cases = report.get("scenarios")
            if (
                not isinstance(report.get("client"), str)
                or type(report.get("exit_code")) is not int
                or not isinstance(cases, dict)
                or set(cases) != set(codex_probe._cases())
                or any(value not in ("passed", "failed", "not_run") for value in cases.values())
            ):
                raise rw.WorkspaceError("INVALID_ACCEPTANCE_REPORT", "invalid native probe result")
            attempt["client_version"] = report["client"]
            attempt["client_exit_code"] = report["exit_code"]
            attempt["scenarios"].update(report["scenarios"])
        if (
            rc == 0
            and attempt.get("client_exit_code") == 0
            and all(attempt["scenarios"][name] == "passed" for name in codex_probe._cases())
        ):
            # The host seals exactly the challenge bytes, then verifies the remote size and MD5.
            item = delivery.adopt_legacy_artifact(
                config,
                source_file=source,
                expected_sha256=digest,
                expected_bytes=len(challenge),
                origin_task_id=wid,
                origin_session_id=wid,
                origin_client_id="codex",
                origin_mode="research-workspace",
                drive_grant_id=grant_id,
                destination=destination,
            )
            did = item["delivery"]["delivery_id"]
            attempt["delivery_id"] = did
            uploaded = delivery.execute_delivery(config, delivery_id=did, dry_run=False)
            attempt["scenarios"]["artifact_delivery"] = (
                "passed" if uploaded.get("status") == "VERIFIED_DELIVERED" else "failed"
            )
    except (delivery.GovernanceError, rw.WorkspaceError) as exc:
        attempt["error"] = {"code": exc.code, "reason": exc.reason}
    finally:
        try:
            rw.archive_workspace(config.storage, wid)
        except rw.WorkspaceError as exc:
            attempt["archive_error"] = {"code": exc.code, "reason": exc.reason}
        attempt["observed_at"] = rw._now_iso()
        _record_attempt(config.governance_root, attempt)
    return {"ok": False, "code": "CODEX_RESEARCH_GUARD_UNAVAILABLE", **attempt}
