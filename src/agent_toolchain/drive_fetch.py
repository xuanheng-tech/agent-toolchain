"""Session-scoped Drive reads. Only the fixed host worker contacts the remote."""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import tempfile
from typing import Any

from agent_toolchain import artifact_delivery as ad
from agent_toolchain import research_workspace as rw

_DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def add_parser(sub: argparse._SubParsersAction) -> None:
    fetch = sub.add_parser("fetch", help="fetch a Drive file into the calling session's inbox")
    actions = fetch.add_subparsers(dest="fetch_action", required=True)
    request = actions.add_parser("request", help="queue a bounded host-side read")
    request.add_argument("--grant-id", required=True)
    request.add_argument("--file-id", required=True)
    request.add_argument("--name")
    status = actions.add_parser("status")
    status.add_argument("--fetch-id", required=True)
    for parser in (
        request,
        status,
        actions.add_parser("list"),
        actions.add_parser("dispatch-pending", help="host only"),
    ):
        parser.add_argument("--json", action="store_true")


def default_inbox_root() -> Path:
    return Path.home() / ".local" / "share" / "agent-toolchain" / "inbox"


def _scope_key(kind: str, identity: Any) -> str:
    return hashlib.sha256(json.dumps([kind, identity]).encode()).hexdigest()


def prepare_inbox(session_id: str) -> Path:
    """Add only this session's inbox to the client's searchable directories at launch."""
    path = default_inbox_root() / _scope_key("session", session_id)
    rw._assert_no_symlink_components(path)
    rw._ensure_private_dir(path, create=True)
    return path


def _session_scope(session: dict) -> str:
    parent = _scope_key("session", session["session_id"])
    process = _scope_key("process", [session["boot_id"], session["pid"], session["start_ticks"]])
    return f"{parent}/{process}"


def guarded_inbox(session: dict) -> Path:
    return default_inbox_root() / _session_scope(session)


def _principal_scope(principal: dict, session: dict | None) -> str:
    kind = principal["principal_type"]
    if session is not None:
        return _session_scope(session)
    if kind == "managed_worktree_agent":
        return _scope_key(
            kind,
            [principal["allocation_id"], principal["ancestor_session_id"], principal["lease_id"]],
        )
    provider = ad._provider_ancestor_key(principal["provider_ancestor"])
    if provider is None:
        raise ad.GovernanceError(
            "UNTRUSTED_CALLER_CONTEXT", "fetch requires an identified agent session"
        )
    return _scope_key(kind, provider)


def _write(path: Path, record: dict, key: bytes) -> None:
    record["mac"] = ad._compute_record_mac(key, record, "mac")
    rw._atomic_write_json(path, record)


def _read(path: Path, key: bytes) -> dict:
    record = rw._read_json_safe(path, missing_code="FETCH_NOT_FOUND")
    if record.get("fetch_id") != path.stem or not hmac.compare_digest(
        ad._compute_record_mac(key, record, "mac"), str(record.get("mac", ""))
    ):
        raise ad.GovernanceError("FETCH_INTEGRITY_ERROR", "invalid signed fetch record")
    return record


def _load(root: Path, fid: str, key: bytes, *, published_only: bool = True) -> dict:
    try:
        record = _read(root / "pending" / f"{fid}.json", key)
    except rw.WorkspaceError as exc:
        if exc.code != "FETCH_NOT_FOUND":
            raise
        return _read(root / "completed" / f"{fid}.json", key)
    # The worker may already have committed the receipt but still be publishing the payload.
    if published_only and record["status"] == "READY":
        return {**record, "status": "PENDING", "receipt": None}
    return record


def _public(record: dict) -> dict:
    return {
        k: record[k]
        for k in ("fetch_id", "grant_id", "file_id", "status", "receipt", "error")
        if k in record
    }


def _grant(cfg: ad.GovernanceConfig, gid: str, principal: dict) -> dict:
    grant = ad.load_and_verify_drive_grant(cfg, gid, access="read")
    ad._enforce_drive_grant_constraints(
        cfg,
        grant_id=gid,
        grant_dict=grant["grant"],
        principal_type=principal["principal_type"],
        client_id=principal["client_id"],
        source_mode=principal["detected_mode"],
        admitted_task_id=principal["admitted_task_id"],
        task_key=principal.get("task_key"),
    )
    return grant


def run(cfg: ad.GovernanceConfig, args: argparse.Namespace) -> dict:
    root = cfg.governance_root / "fetches"
    if args.fetch_action == "dispatch-pending":
        return dispatch(cfg)
    principal, session = ad._resolve_delivery_principal(cfg, allow_research=True)
    scope = _principal_scope(principal, session)
    key = ad._read_gov_key(cfg.governance_root)
    if args.fetch_action == "request":
        grant = _grant(cfg, args.grant_id, principal)
        if (
            not rw._VALID_FOLDER_ID_RE.fullmatch(args.file_id)
            or args.file_id in rw.HARD_DENIED_DRIVE_TOKENS
        ):
            raise ad.GovernanceError("INVALID_DRIVE_FILE_ID", "invalid or forbidden Drive file ID")
        name = ad._validate_utf8_target_name(args.name) if args.name is not None else None
        fid = f"fetch-{secrets.token_hex(12)}"
        record = {
            "fetch_id": fid,
            "file_id": args.file_id,
            "grant_id": grant["grant_id"],
            "grant_sha256": grant["grant_sha256"],
            "status": "PENDING",
            "scope": scope,
            "name": name,
            "principal": {
                k: principal.get(k)
                for k in (
                    "principal_type",
                    "client_id",
                    "detected_mode",
                    "admitted_task_id",
                    "task_key",
                )
            },
        }
        _unused(root, record, key, grant["grant"])
        _write(root / "pending" / f"{fid}.json", record, key)
        return {"ok": True, **_public(record)}
    if args.fetch_action == "status":
        fid = ad._validate_gov_id(args.fetch_id, field_name="fetch_id", code="INVALID_FETCH_ID")
        record = _load(root, fid, key)
        if record["scope"] != scope:
            raise ad.GovernanceError(
                "CALLER_TASK_SCOPE_DENIED", "fetch belongs to a different session"
            )
        return {"ok": True, **_public(record)}
    ids = {p.stem for part in ("pending", "completed") for p in (root / part).glob("fetch-*.json")}
    records = (_load(root, fid, key) for fid in sorted(ids))
    return {"ok": True, "fetches": [_public(r) for r in records if r["scope"] == scope]}


def _children(storage: rw.StorageConfig, remote: str, parent: str) -> list[dict]:
    from agent_toolchain import research_jobs as jobs

    rc, output, err = jobs._run_rclone_job(
        [
            "lsjson",
            "--hash",
            "--drive-skip-shortcuts",
            "--drive-shared-with-me=false",
            "--drive-export-formats",
            "docx",
            "--drive-root-folder-id",
            parent,
            remote,
        ],
        storage,
    )
    if rc:
        raise ad.GovernanceError(
            "DRIVE_METADATA_FAILED", f"rclone lsjson failed ({rc}): {err[:240]}"
        )
    try:
        rows = json.loads(output)
    except ValueError as exc:
        raise ad.GovernanceError("DRIVE_METADATA_FAILED", "lsjson returned invalid JSON") from exc
    if not isinstance(rows, list) or any(
        not isinstance(r, dict)
        or not isinstance(r.get("ID"), str)
        or type(r.get("IsDir")) is not bool
        for r in rows
    ):
        raise ad.GovernanceError("DRIVE_METADATA_FAILED", "invalid child metadata from lsjson")
    return rows


def _locate(storage: rw.StorageConfig, grant: dict, file_id: str) -> tuple[list[str], dict]:
    # Explicit IDs carry a parent locator so even older rclone versions can obtain metadata
    # without traversing unrelated folders. Only the named file is authorized at that parent.
    locator = grant["read_files"].get(file_id)
    if locator and locator != grant["target_folder_id"]:
        for child in _children(storage, grant["remote"], locator):
            if not child["IsDir"] and child["ID"] == file_id:
                return [locator], child
    pending = deque([[grant["target_folder_id"]]])
    seen = set()
    while pending:
        chain = pending.popleft()
        parent = chain[-1]
        if parent in seen or parent in rw.HARD_DENIED_DRIVE_TOKENS:
            continue
        seen.add(parent)
        for child in _children(storage, grant["remote"], parent):
            cid = child["ID"]
            if child["IsDir"]:
                pending.append([*chain, cid])
            elif cid == file_id:
                return chain, child
    raise ad.GovernanceError(
        "DRIVE_FILE_OUT_OF_SCOPE", "file ID not found in authorized Drive scope"
    )


def _recheck(storage: rw.StorageConfig, remote: str, chain: list[str], child: dict) -> None:
    # Recheck every parent edge by ID, and the source version, after downloading into staging.
    for i, parent in enumerate(chain):
        children = _children(storage, remote, parent)
        if i + 1 == len(chain):
            if child in children:
                return
        elif any(row["IsDir"] and row["ID"] == chain[i + 1] for row in children):
            continue
        raise ad.GovernanceError(
            "DRIVE_SOURCE_CHANGED", "Drive parent chain or file metadata changed during fetch"
        )


def _unused(root: Path, record: dict, key: bytes, grant: dict) -> None:
    if grant.get("single_use"):
        for directory in ("pending", "completed"):
            for path in (root / directory).glob("fetch-*.json"):
                if path.stem != record["fetch_id"]:
                    other = _load(root, path.stem, key, published_only=False)
                    if other["grant_id"] == record["grant_id"] and other["status"] == "READY":
                        raise ad.GovernanceError(
                            "SINGLE_USE_GRANT_EXHAUSTED", "a verified fetch consumed this grant"
                        )


def _prepare(cfg: ad.GovernanceConfig, record: dict, stage: Path, key: bytes, path: Path) -> None:
    from agent_toolchain import research_jobs as jobs

    auth = _grant(cfg, record["grant_id"], record["principal"])
    if auth["grant_sha256"] != record["grant_sha256"]:
        raise ad.GovernanceError("GRANT_INTEGRITY_VIOLATION", "fetch grant digest changed")
    grant = auth["grant"]
    root = path.parent.parent
    _unused(root, record, key, grant)
    limit = min(grant["max_file_bytes"], rw.HARD_MAX_READONLY_FILE_BYTES)
    file_id = record["file_id"]
    chain, row = _locate(cfg.storage, grant, file_id)
    size, mime, modified = row.get("Size"), row.get("MimeType"), row.get("ModTime")
    native_doc = size == -1 and mime == _DOCX
    if (
        type(size) is not int
        or (size < 0 and not native_doc)
        or not mime
        or not modified
        or not isinstance(row.get("Name"), str)
    ):
        raise ad.GovernanceError(
            "DRIVE_METADATA_FAILED", "missing file size, MIME type or modification time"
        )
    if size > limit:
        raise ad.GovernanceError(
            "READONLY_INPUT_TOO_LARGE", "source size exceeds fetch grant byte limit"
        )
    name = record["name"] or row["Name"]
    if native_doc and not name.lower().endswith(".docx"):
        name += ".docx"
    name = ad._validate_utf8_target_name(name)
    item = {
        "file_id": file_id,
        "filename": name,
        "alias": "fetch",
        "remote": grant["remote"],
        "export_formats": "docx" if native_doc else None,
    }
    with tempfile.TemporaryDirectory(dir=stage.parent) as tmp:
        check_pem = any(n.lower().endswith(".pem") for n in (row["Name"], name))
        payload = Path(tmp) / ("payload.pem" if check_pem else "payload")
        info = jobs._fetch_drive_input_file(
            item, payload, cfg.storage, max_file_bytes=limit, skip_shortcuts=True
        )
        md5 = (row.get("Hashes") or {}).get("md5") or (row.get("Hashes") or {}).get("MD5")
        if (size >= 0 and size != info["bytes"]) or (md5 and md5.lower() != info["md5"]):
            raise ad.GovernanceError(
                "DRIVE_SOURCE_CHANGED", "download disagrees with Drive size or MD5"
            )
        _recheck(cfg.storage, grant["remote"], chain, row)
        # Revocation and committing this verified read have a single order. Recovery after this
        # point only publishes the already verified bytes, never a second download.
        with rw._file_lock(ad._grant_lock_path(cfg.governance_root)):
            ad.load_and_verify_drive_grant(cfg, record["grant_id"], access="read")
            payload.replace(stage)
            destination = default_inbox_root() / record["scope"] / record["fetch_id"] / name
            record.update(
                status="READY",
                receipt={
                    "file_id": file_id,
                    "remote": grant["remote"],
                    "parent_ids": chain,
                    "size": info["bytes"],
                    "md5": info["md5"],
                    "sha256": info["sha256"],
                    "mimeType": "application/vnd.google-apps.document" if native_doc else mime,
                    "modifiedTime": modified,
                    "export_format": item["export_formats"],
                    "inbox_path": str(destination),
                },
            )
            _write(path, record, key)


def _publish(stage: Path, receipt: dict, *, recovering: bool) -> None:
    dest = Path(receipt["inbox_path"])
    rw._assert_no_symlink_components(dest.parent)
    ad._ensure_gov_private_dir(dest.parent)
    fd, _ = ad._open_dir_no_symlinks(dest.parent)
    try:
        if recovering:
            # Recovery can fall on either side of the rename. Compare the surviving bytes
            # to the committed digest before reporting completion.
            source = stage if stage.exists() else dest
            with os.fdopen(
                os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
            ) as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != receipt["sha256"]:
                    raise ad.GovernanceError(
                        "FETCH_INTEGRITY_ERROR", "committed fetch payload digest mismatch"
                    )
            if source == dest:
                return
        os.replace(stage, dest.name, dst_dir_fd=fd)
    finally:
        os.close(fd)


def dispatch(cfg: ad.GovernanceConfig) -> dict:
    from agent_toolchain import research_jobs as jobs

    ad._ensure_trusted_host_caller(cfg)
    root = cfg.governance_root / "fetches"
    completed = root / "completed"
    results = []
    with rw._file_lock(root / "worker.lock"):
        for path in sorted((root / "pending").glob("fetch-*.json")):
            key = ad._read_gov_key(cfg.governance_root)
            record = _read(path, key)
            inbox = default_inbox_root()
            staging = inbox / ".staging"
            rw._assert_no_symlink_components(staging)
            ad._ensure_gov_private_dir(staging)
            stage = staging / record["fetch_id"]
            recovering = record["status"] == "READY"
            if record["status"] == "PENDING":
                try:
                    _prepare(cfg, record, stage, key, path)
                except (ad.GovernanceError, jobs.JobError, rw.WorkspaceError) as exc:
                    record.update(status="FAILED", error={"code": exc.code, "reason": exc.reason})
                    _write(path, record, key)
            if record["status"] == "READY":
                _publish(stage, record["receipt"], recovering=recovering)
            ad._ensure_gov_private_dir(completed)
            path.replace(completed / path.name)
            results.append(_public(record))
    return {"ok": True, "fetches": results}
