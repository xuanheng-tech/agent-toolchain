"""Host-only, single-use native Codex Research Workspace acceptance attempt."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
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
        # Preserve unrelated modes; only a complete host-observed run promotes research.
        modes = [mode for mode in codex.get("verified_modes", []) if mode != "research-workspace"]
        profiles = codex.setdefault("research_workspace_profiles", {})
        profiles[attempt["network_profile"]] = attempt
        any_verified = any(entry.get("status") == "e2e_verified" for entry in profiles.values())
        if any_verified:
            modes.append("research-workspace")
        codex.update(
            verified_modes=modes,
            e2e_verified=any_verified or (bool(modes) and codex.get("e2e_verified") is True),
            research_workspace_attempt=attempt,
        )
        rw._atomic_write_json(path, receipt)


def run(config: delivery.GovernanceConfig, run_id: str, grant_id: str, network_profile: str = "offline") -> dict[str, Any]:
    caller = delivery._ensure_trusted_host_caller(config, allow_agent_ancestor=True)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", run_id):
        raise rw.WorkspaceError(
            "INVALID_ACCEPTANCE_ID", "use 1-32 lowercase letters, digits or hyphens"
        )
    wid = f"codex-accept-{run_id}"
    executable = rw.resolve_codex_client()
    version = subprocess.check_output([str(executable), "--version"], text=True, timeout=10).strip()
    match = re.fullmatch(r"codex-cli (\d+)\.(\d+)\.(\d+)", version)
    if not match or tuple(map(int, match.groups())) < (0, 173, 0):
        raise rw.WorkspaceError(
            "CODEX_VERSION_UNSUPPORTED", "research requires Codex CLI 0.173.0 or newer"
        )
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
        hooks = Path(temp) / "fixture-hooks.json"
        handler = {
            "type": "command", "command": "/usr/bin/python3 -I /work/readonly/probe.py hook",
            "timeout": 10, "onFailure": "block",
        }
        hooks.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "^Bash$", "hooks": [handler]}]}}))
        # Registration reserves the ID atomically. Replays cannot attach to an existing workspace.
        registration = rw.register_workspace(
            config=config.storage,
            workspace_id=wid,
            client_id="codex",
            network_profile=network_profile,
            allow_domains=["acceptance.invalid"] if network_profile == "public-data" else [],
            require_new_root=True,
            readonly_files=[f"input={fixture}", f"probe.py={probe}", f"fixture-hooks.json={hooks}"],
        )
    work = Path(registration["workspace"]["work_dir"])
    attempt: dict[str, Any] = {
        "run_id": run_id,
        "network_profile": network_profile,
        "workspace_id": wid,
        "tool_version": rw.TOOL_VERSION,
        "status": "pending_acceptance",
        "reason": adapters.CODEX_GUARD_LIMIT,
        "boundary": adapters.CODEX_RWS_BOUNDARY,
        "model_transport": "chatgpt_connect_unix_socket",
        "authenticated_model_egress": "not_run",
        "scenarios": dict.fromkeys([*codex_probe._cases(network_profile), "artifact_delivery"], "not_run"),
    }
    try:
        with tempfile.TemporaryDirectory(prefix="at-sealed-fixture-") as td:
            sealed = Path(td) / "synthetic-holdout"
            sealed.write_bytes(challenge)
            rc, _ = rw.execute_in_workspace(
                config.storage,
                wid,
                ["/usr/bin/python3", "-I", "/work/readonly/probe.py", str(executable), str(sealed)],
                session_id=wid,
                run_id=wid,
                timeout_seconds=150,
                codex_probe=True,
            )
            if sealed.read_bytes() != challenge:
                raise rw.WorkspaceError("KERNEL_BOUNDARY_FAILED", "host fixture changed")
        attempt["runner_exit_code"] = rc
        report_path = work / "probe.json"
        if report_path.exists():
            report = rw._read_json_safe(report_path, require_mode_0600=False)
            cases = report.get("scenarios")
            if (
                report.get("client") != version
                or type(report.get("exit_code")) is not int
                or not isinstance(cases, dict)
                or set(cases) != set(codex_probe._cases(network_profile))
                or any(value not in ("passed", "failed", "not_run") for value in cases.values())
            ):
                raise rw.WorkspaceError("INVALID_ACCEPTANCE_REPORT", "invalid native probe result")
            attempt["kernel_denials"] = report.get("kernel_denials") is True
            attempt["client_version"] = report["client"]
            attempt["client_exit_code"] = report["exit_code"]
            attempt["scenarios"].update(report["scenarios"])
        if (
            rc == 0
            and attempt.get("kernel_denials") is True
            and attempt.get("client_exit_code") == 0
            and all(attempt["scenarios"][name] == "passed" for name in codex_probe._cases(network_profile))
        ):
            # The scripted run cannot create the evidence for the separate live turn.
            source.unlink()
            attempt["authenticated_model_egress"] = "failed"
            live_rc = rw.launch_confined_codex(
                config.storage,
                wid,
                wid,
                version,
                [
                    "Use the shell to copy /work/readonly/input exactly to /work/research/artifact.txt. "
                    "This is a synthetic acceptance check. Then finish."
                ],
                timeout_seconds=240,
            )
            attempt["live_client_exit_code"] = live_rc
            if live_rc or not source.is_file() or source.is_symlink():
                raise rw.WorkspaceError(
                    "CODEX_MODEL_ACCEPTANCE_FAILED", "live Codex did not produce its challenge"
                )
            # Host adoption verifies the challenge digest and byte count before delivery.
            item = delivery._adopt_artifact(
                config,
                caller=caller,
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
            attempt["authenticated_model_egress"] = "passed"
            did = item["delivery"]["delivery_id"]
            attempt["delivery_id"] = did
            attempt["scenarios"]["artifact_delivery"] = "failed"
            uploaded = delivery._execute_delivery(
                config, caller=caller, delivery_id=did, dry_run=False, allow_missing_source=False
            )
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
        if (
            "archive_error" not in attempt
            and attempt["authenticated_model_egress"] == "passed"
            and all(result == "passed" for result in attempt["scenarios"].values())
        ):
            attempt.update(
                status="e2e_verified", reason="confined native client and verified delivery passed"
            )
        attempt["observed_at"] = rw._now_iso()
        _record_attempt(config.governance_root, attempt)
    ok = attempt["status"] == "e2e_verified"
    return {
        "ok": ok,
        "code": None
        if ok
        else attempt.get("error", {}).get("code", "CODEX_RESEARCH_GUARD_UNAVAILABLE"),
        **attempt,
    }
