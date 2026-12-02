#!/usr/bin/env python3
"""Chain the existing Controller/Finalizer/Snapshot delivery commands for one committed task.

submit: publish the task branch (first push via --publish-existing-branch, ahead updates
        via --resume-publish, never force-push), hand off, enqueue and claim the
        integration candidate. Prints the candidate path and whether main moved.
land:   verify mainline baseline & Snapshot Runner branch-review (never auto-accepting
        truncated/bounded reviews), optionally register a verified reproducible .venv
        only when --register-reproducible-venv is explicitly passed, integration-validate,
        acquire publication lease, publish to main, lease-complete, then verify four
        distinct closeout stages: publication, candidate worktree release, source worktree
        release, and optional branch retirement.

Exit codes for land():
  0  fully closed across all requested stages
  1  pre-publication refusal, verification mismatch, or unconfirmed publish failure
  3  published and remote-verified, but candidate checkout release is pending/blocked
  4  published and candidate released, but source checkout release is pending/blocked
  5  published and checkouts released, but branch retirement did not complete

Every refusal comes from the underlying tool or an explicit contract check; this CLI
never silently treats CLEANUP_PENDING as complete and never deletes unclassified files.
Run from an ungoverned cwd (e.g. $HOME).
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any
import uuid

from agent_toolchain import __version__

TOOL_VERSION = __version__
WC = "worktree-controller"
GF = "git-finalize"
SR = "snapshot-runner"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
RETIREMENT_OK_RESULTS = frozenset(
    {
        "REMOTE_BRANCH_RETIRED_VERIFIED",
        "LOCAL_BRANCH_RETIRED_VERIFIED",
        "ALREADY_ABSENT_VERIFIED",
    }
)


def _clip(text: str, limit: int = 400) -> str:
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[:limit]}... [truncated]"


def run(
    argv: list[str], *, cwd: str | None = None, start_new_session: bool = False
) -> tuple[int, str, str]:
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            cwd=cwd,
            start_new_session=start_new_session,
        )
    except OSError as exc:
        sys.exit(f"failed to execute {argv[0]}: {exc}")
    return result.returncode, result.stdout, result.stderr


def parse_json_object(text: str, *, context: str) -> dict[str, Any]:
    raw = text.strip()
    if not raw:
        sys.exit(f"{context}: empty JSON output")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.exit(f"{context}: invalid JSON output ({exc}): {_clip(raw, 200)}")
    if not isinstance(value, dict):
        sys.exit(f"{context}: expected JSON object, got {type(value).__name__}")
    return value


def git_run(repo: str, *args: str) -> tuple[int, str, str]:
    return run(["git", "-C", repo, *args])


def git(repo: str, *args: str) -> str:
    code, out, err = git_run(repo, *args)
    if code != 0:
        subcmd = " ".join(args[:3])
        detail = _clip(err or out)
        sys.exit(f"git {subcmd} failed in {repo} (exit {code}): {detail}")
    return out.strip()


def git_config_get(repo: str, key: str) -> str | None:
    code, out, err = git_run(repo, "config", "--get", "--", key)
    if code == 0:
        return out.strip()
    if code == 1 and not err.strip():
        return None
    sys.exit(f"git config --get {key} failed in {repo} (exit {code}): {_clip(err or out)}")


def ls_remote_oid(repo: str, remote: str, ref: str) -> str | None:
    out = git(repo, "ls-remote", "--refs", "--", remote, ref)
    matches: list[str] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == ref:
            matches.append(parts[0])
    if not matches:
        return None
    if len(matches) != 1 or not HEX40_RE.fullmatch(matches[0]):
        sys.exit(f"ambiguous or invalid ls-remote result for {remote} {ref}: {_clip(out, 200)}")
    return matches[0]


def is_ancestor(repo: str, ancestor: str, descendant: str) -> bool:
    code, _, err = git_run(repo, "merge-base", "--is-ancestor", ancestor, descendant)
    if code == 0:
        return True
    if code == 1:
        return False
    sys.exit(f"git merge-base --is-ancestor failed (exit {code}): {_clip(err)}")


def controller_payload(*args: str, allow_error: bool = False) -> tuple[int, dict[str, Any], str]:
    code, out, err = run([WC, *args, "--json"])
    payload: dict[str, Any] = {}
    if out.strip():
        try:
            parsed = json.loads(out)
        except json.JSONDecodeError as exc:
            if not allow_error:
                sys.exit(
                    f"{WC} {args[0]}: invalid JSON output (exit {code}, {exc}): "
                    f"{_clip(err or out)}"
                )
            return code, {}, err
        if isinstance(parsed, dict):
            payload = parsed
        elif not allow_error:
            sys.exit(f"{WC} {args[0]}: expected JSON object (exit {code})")
    elif not allow_error and code != 0:
        sys.exit(f"{WC} {args[0]} failed (exit {code}): {_clip(err)}")

    decision = payload.get("decision")
    if isinstance(decision, dict):
        print(
            f"{args[0]}: {decision.get('code')} {decision.get('reason') or ''}".rstrip(),
            flush=True,
        )
    if (code != 0 or payload.get("errors")) and not allow_error:
        detail = (
            payload.get("errors")
            or (decision if isinstance(decision, dict) else None)
            or _clip(err)
        )
        sys.exit(f"{args[0]} refused (exit {code}): {detail}")
    return code, payload, err


def controller(*args: str) -> dict[str, Any]:
    _, payload, _ = controller_payload(*args, allow_error=False)
    decision = payload.get("decision")
    if not isinstance(decision, dict):
        sys.exit(f"{args[0]}: missing decision object in Controller response")
    return decision


def _clear_own_runtime_binding(session: dict[str, str], run_id: str) -> None:
    """Remove ONLY the exact dead runtime:process-v1 binding created by this wc-deliver run.

    worktree-session 1.36.5 releases its writer lease via session-end on normal exit but
    leaves its runtime:process-v1 external binding attached until reconciler or binding-remove
    runs. Newer versions (1.36.6+) clean up the binding automatically when no live descendants
    remain, in which case `matches` is empty and this function is a clean no-op.
    """
    repo = session.get("repo")
    owner = session.get("owner")
    if not repo or not owner:
        return
    row = worktree(repo, path=session["path"], required=False)
    if not isinstance(row, dict):
        return
    prefix = "runtime:process-v1:"
    matches: list[str] = []
    for binding in row.get("external_bindings") or []:
        if not isinstance(binding, str) or not binding.startswith(prefix):
            continue
        try:
            data = json.loads(binding[len(prefix) :])
        except json.JSONDecodeError:
            continue
        holder = data.get("holder") if isinstance(data, dict) else None
        if (
            isinstance(holder, dict)
            and holder.get("client_id") == session["client"]
            and holder.get("session_id") == session["session"]
            and holder.get("run_id") == run_id
        ):
            matches.append(binding)
    for binding in matches:
        current = worktree(repo, path=session["path"], required=False)
        if not isinstance(current, dict) or binding not in (current.get("external_bindings") or []):
            continue
        controller(
            "binding-remove",
            "--repo",
            repo,
            "--path",
            session["path"],
            "--expected-record-version",
            str(current["record_version"]),
            "--owner",
            owner,
            "--binding",
            binding,
        )


def finalizer(
    argv: list[str],
    expected_mode: str,
    session: dict[str, str] | None = None,
) -> dict[str, Any]:
    cmd = list(argv)
    own_run_id: str | None = None
    if session:
        own_run_id = f"deliver-{uuid.uuid4()}"
        cmd = [
            "worktree-session",
            "--path",
            session["path"],
            "--client-id",
            session["client"],
            "--session-id",
            session["session"],
            "--run-id",
            own_run_id,
            *cmd,
        ]
    try:
        code, out, err = run(cmd, start_new_session=bool(session))
    finally:
        if session and own_run_id:
            _clear_own_runtime_binding(session, own_run_id)
    summaries: list[dict[str, Any]] = []
    for line in out.splitlines():
        stripped = line.lstrip()
        if not stripped.startswith("{"):
            continue
        try:
            value = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and "finalizer_version" in value:
            summaries.append(value)
    if code != 0 or len(summaries) != 1:
        detail = ""
        if len(summaries) == 1:
            s = summaries[0]
            detail = (
                f" [error_code={s.get('error_code')}, phase={s.get('final_phase')}, "
                f"reason={s.get('reason')}, next_action={s.get('next_action')}]"
            )
        elif err.strip():
            detail = f" [stderr={_clip(err, 250)}]"
        sys.exit(
            f"git-finalize {expected_mode}: outcome unconfirmed "
            f"(exit {code}, {len(summaries)} receipts){detail}"
        )
    summary = summaries[0]
    if (
        summary.get("summary_schema_version") != 1
        or summary.get("mode") != expected_mode
        or summary.get("status") != "success"
        or summary.get("final_phase") != "complete"
    ):
        sys.exit(
            f"git-finalize {expected_mode}: unexpected or unsuccessful receipt "
            f"(schema={summary.get('summary_schema_version')}, mode={summary.get('mode')}, "
            f"status={summary.get('status')}, phase={summary.get('final_phase')}, "
            f"reason={summary.get('reason')})"
        )
    if expected_mode in {"publish_existing_branch", "resume"}:
        push = summary.get("push")
        if not isinstance(push, dict) or push.get("result") != "succeeded":
            sys.exit(
                f"git-finalize {expected_mode}: push did not report succeeded ({push!r})"
            )
        if expected_mode == "resume":
            mode_result = summary.get("mode_result")
            if not isinstance(mode_result, dict) or mode_result.get("publish_kind") != "existing_commits":
                kind = mode_result.get("publish_kind") if isinstance(mode_result, dict) else None
                sys.exit(
                    f"git-finalize {expected_mode}: unexpected resume publish_kind ({kind!r})"
                )
    elif expected_mode in {"retire_remote_branch", "retire_local_branch"}:
        mode_result = summary.get("mode_result")
        ret_result = mode_result.get("result") if isinstance(mode_result, dict) else None
        if ret_result not in RETIREMENT_OK_RESULTS:
            sys.exit(
                f"git-finalize {expected_mode}: retirement result not verified ({ret_result!r})"
            )
    print(f"git-finalize ({expected_mode}): {summary['status']}", flush=True)
    return summary


def snapshot_runner(*args: str) -> dict[str, Any]:
    code, out, err = run([SR, *args], cwd=tempfile.gettempdir())
    if code != 0:
        sys.exit(f"{SR} {args[0]} failed (exit {code}): {_clip(err or out)}")
    return parse_json_object(out, context=f"{SR} {args[0]}")


def status_of(repo: str) -> dict[str, Any]:
    code, out, err = run([WC, "status", "--repo", repo, "--json"])
    if code != 0:
        sys.exit(f"Controller status unavailable (exit {code}): {_clip(err or out)}")
    status = parse_json_object(out, context=f"{WC} status")
    if status.get("errors") or not (status.get("repository") or {}).get("repository_id"):
        sys.exit(
            f"Controller status did not identify the repository: "
            f"{status.get('errors') or 'missing repository_id'}"
        )
    return status


def worktree(
    repo: str,
    *,
    path: str | None = None,
    allocation: str | None = None,
    required: bool = True,
) -> dict[str, Any] | None:
    status = status_of(repo)
    for row in status.get("worktrees") or []:
        if (path and row.get("path") == path) or (
            allocation and row.get("allocation_id") == allocation
        ):
            return row
    if required:
        sys.exit(f"no Controller worktree for {path or allocation}")
    return None


def integration_intent_for(
    repo: str, *, allocation_id: str, intent_id: str | None = None
) -> dict[str, Any] | None:
    code, out, err = run([WC, "integration-queue", "--repo", repo, "--json"])
    if code != 0:
        sys.exit(f"Controller integration-queue unavailable (exit {code}): {_clip(err or out)}")
    payload = parse_json_object(out, context=f"{WC} integration-queue")
    decision = payload.get("decision") or {}
    for item in decision.get("intents") or []:
        if intent_id and item.get("intent_id") == intent_id:
            return item
        if item.get("allocation_id") == allocation_id:
            return item
    return None


def has_registered_reproducible_venv(row: dict[str, Any] | None) -> bool:
    if not isinstance(row, dict):
        return False
    worktree_path = Path(str(row.get("path") or ""))
    for resource in row.get("disposable_resources") or []:
        if (
            isinstance(resource, dict)
            and resource.get("path") == ".venv"
            and resource.get("kind") == "python-venv"
            and resource.get("state") == "registered"
            and resource.get("reproducible") is True
            and resource.get("teardown_policy") == "on-release"
            and (worktree_path / ".venv").exists()
        ):
            return True
    return False


def _inspect_candidate_ignored_entries(checkout: str) -> tuple[list[str], list[str]]:
    """Return (non_ignored_entries, ignored_entries) from git status --ignored=matching -z."""
    code, out, err = git_run(checkout, "status", "--ignored=matching", "--porcelain=v1", "-z")
    if code != 0:
        sys.exit(
            f"git status --ignored=matching failed in {checkout} (exit {code}): {_clip(err or out)}"
        )
    tokens = out.split("\0")
    non_ignored: list[str] = []
    ignored: list[str] = []
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if not entry:
            continue
        if len(entry) < 4 or entry[2] != " ":
            sys.exit(f"unexpected git status porcelain entry in {checkout}: {entry!r}")
        xy = entry[:2]
        rel = entry[3:].rstrip("/")
        if xy[0] in {"R", "C"} or xy[1] in {"R", "C"}:
            idx += 1
        if xy == "!!":
            ignored.append(rel)
        else:
            non_ignored.append(rel)
    return non_ignored, ignored


def _ensure_reproducible_venv_registered(
    a: argparse.Namespace,
    row: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Explicit opt-in registration for a candidate's rebuildable `.venv/`.

    Never auto-registers or deletes unknown/unclassified files: fails closed if any tracked,
    untracked, or non-`.venv` ignored entry exists, or if `.venv` fails local shape checks.
    All authoritative resource/CAS/ownership gates remain enforced by Worktree Controller.
    """
    if not getattr(a, "register_reproducible_venv", False):
        return row, {"requested": False, "status": "not_requested"}

    path = str(row["path"])
    non_ignored, ignored = _inspect_candidate_ignored_entries(path)
    if non_ignored:
        sys.exit(
            f"--register-reproducible-venv refused: candidate checkout {path} has tracked or "
            f"untracked changes ({non_ignored}); resolve them before landing"
        )
    other_ignored = sorted(item for item in ignored if item != ".venv")
    if other_ignored:
        sys.exit(
            f"--register-reproducible-venv refused: candidate checkout {path} contains "
            f"unclassified ignored paths besides .venv ({other_ignored}); never auto-registering "
            "or deleting unknown files"
        )

    if has_registered_reproducible_venv(row):
        return row, {
            "requested": True,
            "status": "already_registered",
            "path": ".venv",
            "record_version": row.get("record_version"),
        }

    venv_path = Path(path) / ".venv"
    venv_present = venv_path.exists() or venv_path.is_symlink()
    if not venv_present and ".venv" not in ignored:
        return row, {"requested": True, "status": "absent"}

    if ".venv" not in ignored:
        sys.exit(
            f"--register-reproducible-venv refused: .venv in {path} is not Git-ignored; "
            "only Git-ignored rebuildable virtualenvs may be registered"
        )
    if venv_path.is_symlink() or not venv_path.is_dir() or venv_path.is_mount():
        sys.exit(
            f"--register-reproducible-venv refused: {venv_path} must be a regular, local, "
            "non-symlink directory"
        )
    pyvenv_cfg = venv_path / "pyvenv.cfg"
    if pyvenv_cfg.is_symlink() or not pyvenv_cfg.is_file():
        sys.exit(
            f"--register-reproducible-venv refused: {pyvenv_cfg} is missing or is a symlink; "
            "refusing to register non-virtualenv directory"
        )

    controller(
        "resource-register",
        "--repo",
        a.repo,
        "--path",
        path,
        "--expected-record-version",
        str(row["record_version"]),
        "--owner",
        a.owner,
        "--resource-path",
        ".venv",
        "--kind",
        "python-venv",
        "--reproducible",
        "--creator",
        a.owner,
        "--teardown-policy",
        "on-release",
    )
    updated_row = worktree(a.repo, path=path)
    assert updated_row is not None
    if not has_registered_reproducible_venv(updated_row):
        sys.exit(
            f"--register-reproducible-venv failed verification: Controller did not record "
            f"reproducible on-release .venv for {path}"
        )
    return updated_row, {
        "requested": True,
        "status": "registered",
        "path": ".venv",
        "record_version": updated_row["record_version"],
    }


def _candidate_cleanup_recovery_commands(
    repo: str,
    *,
    path: str,
    record_version: int | None,
    owner: str,
    receipt_id: str,
    blocker: str | None,
) -> list[str]:
    rv_str = str(record_version) if record_version is not None else "<record_version>"
    next_rv = str(record_version + 1) if record_version is not None else "<next_record_version>"
    if blocker == "IGNORED_CONTENT":
        return [
            f"git -C {path} status --ignored=matching --short",
            (
                f"# If ONLY a rebuildable task-local .venv/ is listed, register it explicitly:\n"
                f"{WC} resource-register --repo {repo} --path {path} "
                f"--expected-record-version {rv_str} --owner {owner} "
                f"--resource-path .venv --kind python-venv --reproducible "
                f"--creator {owner} --teardown-policy on-release --json"
            ),
            (
                f"{WC} release --repo {repo} --path {path} "
                f"--expected-record-version {next_rv} "
                f"--publication-receipt-id {receipt_id} --teardown-reproducible-venv --dry-run --json"
            ),
            (
                f"{WC} release --repo {repo} --path {path} "
                f"--expected-record-version {next_rv} "
                f"--publication-receipt-id {receipt_id} --teardown-reproducible-venv --json"
            ),
        ]
    return [
        f"{WC} doctor --repo {repo} --json",
        (
            f"{WC} release --repo {repo} --path {path} "
            f"--expected-record-version {rv_str} "
            f"--publication-receipt-id {receipt_id} --dry-run --json"
        ),
    ]


def _source_cleanup_recovery_commands(
    repo: str,
    *,
    path: str,
    record_version: int | None,
    owner: str,
    blocker: str | None,
) -> list[str]:
    rv_str = str(record_version) if record_version is not None else "<record_version>"
    next_rv = str(record_version + 1) if record_version is not None else "<next_record_version>"
    if blocker == "IGNORED_CONTENT":
        return [
            f"git -C {path} status --ignored=matching --short",
            (
                f"# If ONLY a rebuildable task-local .venv/ is listed, register it explicitly:\n"
                f"{WC} resource-register --repo {repo} --path {path} "
                f"--expected-record-version {rv_str} --owner {owner} "
                f"--resource-path .venv --kind python-venv --reproducible "
                f"--creator {owner} --teardown-policy on-release --json"
            ),
            (
                f"{WC} release --repo {repo} --path {path} "
                f"--expected-record-version {next_rv} --owner-release {owner} "
                f"--teardown-reproducible-venv --dry-run --json"
            ),
        ]
    return [
        f"{WC} doctor --repo {repo} --json",
        (
            f"{WC} release --repo {repo} --path {path} "
            f"--expected-record-version {rv_str} --owner-release {owner} --dry-run --json"
        ),
    ]


def _verify_snapshot_fields(
    *,
    digest: str,
    checkout: Path,
    branch: str,
    oid: str,
    expected_base: str,
) -> dict[str, Any]:
    expected_fields = {
        "target_ref": f"refs/heads/{branch}",
        "target_head": oid,
        "base_commit": expected_base,
        "merge_base_commit": expected_base,
    }
    read = snapshot_runner(
        "read",
        digest,
        "--repo",
        str(checkout),
        "--fields",
        ",".join(expected_fields),
    )
    if (
        read.get("evidence_schema_version") != 1
        or read.get("command") != "branch-review"
        or read.get("snapshot_id") != digest
        or read.get("repository") != checkout.name
    ):
        sys.exit(
            "Snapshot Runner read failed candidate identity check: "
            f"expected command=branch-review repository={checkout.name} snapshot_id={digest}, "
            f"got command={read.get('command')} repository={read.get('repository')} "
            f"snapshot_id={read.get('snapshot_id')}"
        )
    observed_fields = (read.get("evidence") or {}).get("fields")
    if observed_fields != expected_fields:
        sys.exit(
            "Snapshot Runner branch-review baseline/target mismatch:\n"
            f"  expected: {json.dumps(expected_fields, sort_keys=True)}\n"
            f"  observed: {json.dumps(observed_fields, sort_keys=True)}"
        )
    return read


def verify_branch_review(
    a: argparse.Namespace,
    *,
    row: dict[str, Any],
    path: str,
    branch: str,
    oid: str,
    expected_base: str,
) -> tuple[str, dict[str, Any]]:
    checkout = Path(path)
    mainline_ref = (
        a.mainline
        if a.mainline.startswith(("refs/heads/", "refs/tags/"))
        else f"refs/heads/{a.mainline}"
    )

    if a.reviewed_bounded_snapshot:
        raw_ref = a.reviewed_bounded_snapshot.strip()
        if raw_ref.startswith("snapshot-runner:bounded:"):
            digest = raw_ref.removeprefix("snapshot-runner:bounded:")
        elif raw_ref.startswith("snapshot-runner:"):
            sys.exit(
                "--reviewed-bounded-snapshot expects a 64-hex SHA-256 (or snapshot-runner:bounded:<sha256>)"
            )
        else:
            digest = raw_ref
        if not HEX64_RE.fullmatch(digest):
            sys.exit(f"--reviewed-bounded-snapshot requires a 64-hex SHA-256, got: {raw_ref!r}")
        read = _verify_snapshot_fields(
            digest=digest,
            checkout=checkout,
            branch=branch,
            oid=oid,
            expected_base=expected_base,
        )
        status = read.get("status")
        truncated = read.get("truncated")
        evidence_gap = read.get("evidence_gap")
        if not (status == "partial" or truncated is True or evidence_gap is True):
            sys.exit(
                f"snapshot {digest} is complete (status={status}, truncated={truncated}, "
                f"evidence_gap={evidence_gap}); do not pass --reviewed-bounded-snapshot for a complete review"
            )
        return f"snapshot-runner:bounded:{digest}", {
            "snapshot_id": digest,
            "reference": f"snapshot-runner:bounded:{digest}",
            "coverage": "bounded_explicitly_reviewed",
            "status": status,
            "truncated": truncated,
            "evidence_gap": evidence_gap,
            "base_commit": expected_base,
            "merge_base_commit": expected_base,
        }

    # Check local mainline ref alignment BEFORE invoking Snapshot Runner branch-review.
    code, local_main_out, err = git_run(a.repo, "rev-parse", "--verify", f"{mainline_ref}^{{commit}}")
    if code != 0:
        sys.exit(
            f"local mainline ref {mainline_ref} could not be resolved for branch-review: {_clip(err)}"
        )
    local_main_oid = local_main_out.strip()
    if local_main_oid != expected_base:
        if is_ancestor(a.repo, local_main_oid, expected_base):
            sys.exit(
                f"local {mainline_ref} ({local_main_oid[:12]}) lags candidate base_main_oid "
                f"({expected_base[:12]}); snapshot-runner branch-review would include unrelated commits "
                "and fail candidate baseline verification.\n"
                f"Refresh canonical first:\n"
                f"  {WC} canonical-refresh --repo {a.repo} --dry-run --json\n"
                f"  {WC} canonical-refresh --repo {a.repo} --json"
            )
        if is_ancestor(a.repo, expected_base, local_main_oid):
            sys.exit(
                f"local {mainline_ref} ({local_main_oid[:12]}) has moved ahead of candidate "
                f"base_main_oid ({expected_base[:12]}).\n"
                "Refresh and re-test the candidate before landing:\n"
                f"  {WC} integration-refresh --repo {a.repo} --path {path} "
                f"--expected-record-version {row['record_version']} --owner {a.owner} --json"
            )
        sys.exit(
            f"local {mainline_ref} ({local_main_oid[:12]}) diverged from candidate "
            f"base_main_oid ({expected_base[:12]}); refusing branch-review"
        )

    review = snapshot_runner("branch-review", "--repo", path, a.mainline, "--summary")
    digest = review.get("snapshot_id")
    if (
        review.get("command") != "branch-review"
        or review.get("head") != oid
        or review.get("repository") != checkout.name
        or not isinstance(digest, str)
        or not HEX64_RE.fullmatch(digest)
    ):
        sys.exit(
            "Snapshot Runner branch-review summary failed candidate identity check: "
            f"{json.dumps(review, ensure_ascii=False)}"
        )

    read = _verify_snapshot_fields(
        digest=digest,
        checkout=checkout,
        branch=branch,
        oid=oid,
        expected_base=expected_base,
    )

    status = review.get("status")
    truncated = review.get("truncated")
    evidence_gap = review.get("evidence_gap")
    if (
        status != "complete"
        or truncated is not False
        or evidence_gap is not False
        or read.get("status") != "complete"
        or read.get("truncated") is not False
        or read.get("evidence_gap") is not False
    ):
        index_payload = snapshot_runner("read", digest, "--repo", path)
        raw_gaps = (index_payload.get("evidence") or {}).get("evidence_gaps") or []
        gaps = [
            {
                "kind": g.get("kind"),
                "subject": g.get("subject"),
                "reason": g.get("reason"),
                "omitted": g.get("omitted"),
            }
            for g in raw_gaps
            if isinstance(g, dict)
        ]
        inspect_cmds = [f"{SR} read {digest} --repo {path}"]
        seen_subjects: set[str] = set()
        for g in gaps:
            subj = g.get("subject")
            if isinstance(subj, str) and "/" in subj and subj not in seen_subjects and len(seen_subjects) < 5:
                seen_subjects.add(subj)
                inspect_cmds.append(f"{SR} read {digest} --repo {path} --path {subj}")
        gap_report = {
            "error": "SNAPSHOT_COVERAGE_INCOMPLETE",
            "message": (
                "Snapshot Runner branch-review is partial/truncated or has evidence gaps; "
                "wc-deliver never auto-accepts bounded reviews"
            ),
            "snapshot_id": digest,
            "artifact": review.get("artifact"),
            "status": status,
            "truncated": truncated,
            "evidence_gap": evidence_gap,
            "gap_count": len(gaps),
            "gaps": gaps[:20],
            "next_steps": [
                "Inspect the artifact and every listed gap directly before deciding whether the change is fully reviewed:",
                *inspect_cmds,
                (
                    "Only AFTER explicitly reviewing the gaps (and confirming no unreviewed risk), "
                    f"re-run with --reviewed-bounded-snapshot {digest}"
                ),
            ],
        }
        print(json.dumps(gap_report, indent=2, ensure_ascii=False), file=sys.stderr)
        sys.exit(
            f"branch-review snapshot {digest} is incomplete "
            f"(status={status}, truncated={truncated}, evidence_gap={evidence_gap}, gaps={len(gaps)}); "
            "explicit manual gap review required before landing"
        )

    return f"snapshot-runner:{digest}", {
        "snapshot_id": digest,
        "reference": f"snapshot-runner:{digest}",
        "coverage": "complete",
        "status": "complete",
        "truncated": False,
        "evidence_gap": False,
        "base_commit": expected_base,
        "merge_base_commit": expected_base,
    }


def submit(a: argparse.Namespace) -> None:
    row = worktree(a.repo, path=a.path)
    assert row is not None
    if row.get("owner") != a.owner:
        sys.exit(f"source owner does not match (recorded={row.get('owner')!r}, requested={a.owner!r})")
    dirty = git(a.path, "status", "--porcelain")
    if dirty:
        sys.exit(
            f"source checkout {a.path} has uncommitted changes; commit with git-finalize before submit"
        )
    head = git(a.path, "rev-parse", "HEAD")
    branch = git(a.path, "symbolic-ref", "--short", "HEAD")
    session = {
        "repo": a.repo,
        "owner": a.owner,
        "path": a.path,
        "client": a.client_id,
        "session": a.session_id,
    }
    branch_ref = f"refs/heads/{branch}"

    remote_oid = ls_remote_oid(a.repo, a.remote, branch_ref)
    if remote_oid is None:
        finalizer(
            [
                GF,
                "--publish-existing-branch",
                head,
                "--remote",
                a.remote,
                "--remote-branch",
                branch,
                "--repo",
                a.path,
                "--summary",
            ],
            "publish_existing_branch",
            None,
        )
    elif remote_oid == head:
        print(f"remote branch {a.remote}/{branch} already at HEAD {head[:12]}; skipping push", flush=True)
    else:
        # Remote branch already exists at a different commit: allow ONLY fast-forward ahead via --resume-publish.
        up_remote = git_config_get(a.path, f"branch.{branch}.remote")
        up_merge = git_config_get(a.path, f"branch.{branch}.merge")
        if up_remote != a.remote or up_merge != branch_ref:
            sys.exit(
                f"remote branch {branch_ref} already exists at {remote_oid} (local HEAD {head}), "
                f"but local branch {branch} tracks {up_remote!r}:{up_merge!r} instead of "
                f"{a.remote!r}:{branch_ref!r}; inspect divergence or set upstream explicitly "
                "(wc-deliver never force-pushes)"
            )
        has_remote_commit = git_run(a.path, "cat-file", "-e", f"{remote_oid}^{{commit}}")[0] == 0
        if has_remote_commit and not is_ancestor(a.path, remote_oid, head):
            sys.exit(
                f"remote branch {a.remote}/{branch} ({remote_oid[:12]}) is not an ancestor of "
                f"local HEAD ({head[:12]}); branch is behind or diverged (refusing force-push)"
            )
        finalizer(
            [
                GF,
                "--resume-publish",
                head,
                "--repo",
                a.path,
                "--summary",
            ],
            "resume",
            session,
        )

    verified_remote_oid = ls_remote_oid(a.repo, a.remote, branch_ref)
    if verified_remote_oid != head:
        sys.exit(
            f"remote source branch {branch_ref} ({verified_remote_oid}) differs from "
            f"proposed handoff HEAD ({head})"
        )

    # The governed publish session bumps the record; hand off against the current one.
    refreshed_row = worktree(a.repo, path=a.path)
    assert refreshed_row is not None
    controller(
        "handoff",
        "--repo",
        a.repo,
        "--path",
        a.path,
        "--expected-record-version",
        str(refreshed_row["record_version"]),
        "--kind",
        "integration-ready",
        "--commit",
        head,
        "--finalizer-record-id",
        head,
    )
    key = f"{refreshed_row['task_key']}-integrate"
    queued = controller(
        "integration-enqueue",
        "--repo",
        a.repo,
        "--task-key",
        key,
        "--authority-key",
        key,
        "--module",
        refreshed_row.get("module") or a.module,
        "--owner",
        a.owner,
        "--source-allocation",
        refreshed_row["allocation_id"],
    )
    claimed = controller(
        "integration-claim",
        "--repo",
        a.repo,
        "--owner",
        a.owner,
        "--intent-id",
        queued["intent_id"],
    )
    if claimed.get("intent_id") != queued["intent_id"] or not claimed.get("allocation_id"):
        sys.exit(f"integration intent {queued['intent_id']} has no confirmed candidate")
    candidate = worktree(a.repo, allocation=claimed["allocation_id"])
    assert candidate is not None
    print(
        json.dumps(
            {
                "candidate_allocation": claimed["allocation_id"],
                "candidate_path": candidate["path"],
                "candidate_oid": claimed.get("candidate_oid"),
                "task_commit": head,
                "task_branch": branch,
                "main_moved": claimed.get("candidate_oid") != head,
            },
            indent=2,
        )
    )


def land(a: argparse.Namespace) -> None:
    row = worktree(a.repo, allocation=a.candidate_allocation)
    assert row is not None
    if row.get("owner") != a.owner:
        sys.exit(f"candidate owner does not match (recorded={row.get('owner')!r}, requested={a.owner!r})")
    if row.get("role") != "integration":
        sys.exit(f"allocation {a.candidate_allocation} is role={row.get('role')!r}, expected 'integration'")

    path = row["path"]
    oid = git(path, "rev-parse", "HEAD")
    branch = git(path, "symbolic-ref", "--short", "HEAD")
    source_allocations = list(row.get("source_allocations") or [])

    intent = integration_intent_for(
        a.repo,
        allocation_id=row["allocation_id"],
        intent_id=row.get("integration_intent_id"),
    )
    expected_base = (intent or {}).get("base_main_oid") or row.get("base_commit")
    if not isinstance(expected_base, str) or not HEX40_RE.fullmatch(expected_base):
        sys.exit(
            f"could not determine exact 40-hex base_main_oid for candidate {row['allocation_id']}"
        )

    snapshot_ref, snapshot_summary = verify_branch_review(
        a,
        row=row,
        path=path,
        branch=branch,
        oid=oid,
        expected_base=expected_base,
    )

    row, venv_registration = _ensure_reproducible_venv_registered(a, row)

    controller(
        "integration-validate",
        "--repo",
        a.repo,
        "--path",
        path,
        "--expected-record-version",
        str(row["record_version"]),
        "--owner",
        a.owner,
        "--validation-evidence-id",
        a.validation_evidence_id,
        "--tests-receipt-id",
        a.tests_receipt_id,
        *(["--tests-evidence-file", a.tests_evidence_file] if a.tests_evidence_file else []),
        "--snapshot-receipt-id",
        snapshot_ref,
    )

    run_id = f"deliver-{uuid.uuid4()}"
    validated_row = worktree(a.repo, path=path)
    assert validated_row is not None
    lease = controller(
        "lease-acquire",
        "--repo",
        a.repo,
        "--path",
        path,
        "--expected-record-version",
        str(validated_row["record_version"]),
        "--owner",
        a.owner,
        "--run-id",
        run_id,
    )
    if lease.get("code") == "NEEDS_REPREPARE":
        rv_hint = lease.get("record_version")
        rv_str = str(rv_hint) if isinstance(rv_hint, int) else "<record_version>"
        sys.exit(
            f"lease-acquire returned NEEDS_REPREPARE ({lease.get('reason') or 'origin/main changed'});\n"
            "Refresh canonical and re-prepare the candidate before landing:\n"
            f"  {WC} canonical-refresh --repo {a.repo} --json\n"
            f"  {WC} integration-refresh --repo {a.repo} --path {path} "
            f"--expected-record-version {rv_str} --owner {a.owner} --json"
        )
    if lease.get("code") != "PUBLICATION_LEASE_ACQUIRED" or not lease.get("lease_id"):
        sys.exit(f"lease-acquire did not grant a publication lease: {lease!r}")
    print(f"Publication lease {lease['lease_id']}, run {run_id}, candidate {oid}", flush=True)

    repo_state = status_of(a.repo)["repository"]
    active = repo_state.get("publication_lease")
    identity = {
        "repository_id": repo_state["repository_id"],
        "allocation_id": row["allocation_id"],
        "candidate_oid": oid,
        "lease_id": lease["lease_id"],
        "run_id": run_id,
        "remote": repo_state["publication_remote"],
        "target_ref": lease["target_ref"],
        "expected_main_oid": lease["expected_main_oid"],
    }
    if not isinstance(active, dict) or any(active.get(k) != v for k, v in identity.items()):
        sys.exit("Controller no longer holds the original publication lease")

    try:
        published = finalizer(
            [
                GF,
                "--publish-integration-candidate",
                oid,
                "--repo",
                path,
                "--lease-id",
                lease["lease_id"],
                "--run-id",
                run_id,
                "--summary",
            ],
            "integration_candidate_publish",
        )
        expected = {
            **identity,
            "record_id": f"git-finalizer-integration-{lease['lease_id']}-{oid}",
            "remote_verify": {"status": "verified", "oid": oid},
        }
        if any(published.get(k) != v for k, v in expected.items()):
            sys.exit("publication receipt differs from the original leased operation")
    except (SystemExit, ValueError) as error:
        # A ref observation can identify a side effect but cannot issue a Finalizer receipt.
        current = status_of(a.repo)["repository"].get("publication_lease")
        same = bool(isinstance(current, dict) and all(current.get(k) == v for k, v in identity.items()))
        code, out, _ = git_run(
            a.repo, "ls-remote", "--refs", "--", identity["remote"], identity["target_ref"]
        )
        matches = code == 0 and out.split() == [oid, identity["target_ref"]]
        print(
            json.dumps(
                {
                    "original_operation": identity,
                    "same_live_lease": same,
                    "remote_candidate_verified": matches,
                    "ref_query_exit": code,
                    "completion": "unconfirmed",
                }
            ),
            file=sys.stderr,
        )
        sys.exit(str(error))

    leased_row = worktree(a.repo, path=path)
    assert leased_row is not None
    done = controller(
        "lease-complete",
        "--repo",
        a.repo,
        "--path",
        path,
        "--expected-record-version",
        str(leased_row["record_version"]),
        "--lease-id",
        lease["lease_id"],
        "--published-commit",
        oid,
        "--finalizer-record-id",
        published["record_id"],
        "--run-id",
        run_id,
        "--auto-release",
    )
    receipt_id = done.get("receipt_id")
    if (
        not isinstance(receipt_id, str)
        or not receipt_id
        or done.get("code") not in {"PUBLICATION_RELEASED", "PUBLICATION_COMPLETED"}
        or done.get("commit") != oid
    ):
        sys.exit(f"lease-complete returned unexpected decision payload: {done!r}")

    # Stage 1: Publication verified
    report: dict[str, Any] = {
        "overall_status": "in_progress",
        "snapshot": snapshot_summary,
        "reproducible_venv": venv_registration,
        "publication": {
            "status": "remote_verified",
            "commit": oid,
            "receipt_id": receipt_id,
            "finalizer_record_id": published["record_id"],
            "decision_code": done.get("code"),
        },
        "candidate_release": {},
        "source_release": {},
        "branch_retirement": {},
    }

    # Stage 2: Candidate worktree release verification
    cleanup = done.get("cleanup") if isinstance(done.get("cleanup"), dict) else {}
    cleanup_result = cleanup.get("result")
    cleanup_blocker = cleanup.get("blocker")
    cand_lifecycle = done.get("candidate_release_status")
    source_trigger = (
        done.get("source_release_trigger")
        if isinstance(done.get("source_release_trigger"), dict)
        else {}
    )

    if cand_lifecycle == "RELEASED" and cleanup_result == "RELEASED":
        still_present = worktree(a.repo, allocation=row["allocation_id"], required=False)
        if still_present is not None:
            report["candidate_release"] = {
                "status": "drift_still_registered",
                "allocation_id": row["allocation_id"],
                "path": still_present.get("path"),
                "lifecycle": still_present.get("lifecycle"),
                "blocker": "CANDIDATE_STILL_REGISTERED",
            }
            report["source_release"] = {
                "status": "skipped_candidate_drift",
                "trigger": source_trigger,
            }
            report["branch_retirement"] = {
                "status": "skipped_pending_cleanup",
                "task_branch": a.task_branch,
            }
            report["overall_status"] = "published_cleanup_pending"
            print(json.dumps(report, indent=2, ensure_ascii=False))
            sys.exit(3)
        report["candidate_release"] = {
            "status": "released",
            "allocation_id": row["allocation_id"],
            "cleanup_result": cleanup_result,
            "lifecycle": cand_lifecycle,
        }
    elif cleanup_result == "NOT_REQUESTED" and cand_lifecycle == "PUBLISHED":
        # Formal guarded release fallback when auto-release did not execute;
        # never auto-register or delete unclassified files.
        cand_row = worktree(a.repo, allocation=row["allocation_id"], required=False)
        if cand_row is None:
            report["candidate_release"] = {
                "status": "released",
                "allocation_id": row["allocation_id"],
                "cleanup_result": "RELEASED",
                "lifecycle": "RELEASED",
            }
        else:
            rel_args = [
                "release",
                "--repo",
                a.repo,
                "--path",
                cand_row["path"],
                "--expected-record-version",
                str(cand_row["record_version"]),
                "--publication-receipt-id",
                receipt_id,
            ]
            if has_registered_reproducible_venv(cand_row):
                rel_args.append("--teardown-reproducible-venv")
            rel_code, rel_payload, _ = controller_payload(*rel_args, allow_error=True)
            if rel_code == 0 and not rel_payload.get("errors"):
                rel_dec = rel_payload.get("decision") or {}
                if isinstance(rel_dec.get("source_release_trigger"), dict):
                    source_trigger = rel_dec["source_release_trigger"]
                report["candidate_release"] = {
                    "status": "released",
                    "allocation_id": row["allocation_id"],
                    "cleanup_result": "RELEASED",
                    "release_receipt_id": rel_dec.get("release_receipt_id"),
                }
            else:
                errs = rel_payload.get("errors") or []
                blocker = (errs[0].get("code") if errs and isinstance(errs[0], dict) else None) or "RELEASE_REFUSED"
                report["candidate_release"] = {
                    "status": "cleanup_pending",
                    "allocation_id": row["allocation_id"],
                    "path": cand_row["path"],
                    "record_version": cand_row["record_version"],
                    "lifecycle": cand_row.get("lifecycle"),
                    "cleanup_result": "CLEANUP_PENDING",
                    "blocker": blocker,
                    "errors": errs,
                    "recovery_commands": _candidate_cleanup_recovery_commands(
                        a.repo,
                        path=cand_row["path"],
                        record_version=cand_row.get("record_version"),
                        owner=a.owner,
                        receipt_id=receipt_id,
                        blocker=blocker,
                    ),
                }
                report["source_release"] = {
                    "status": "waiting_on_candidate_release",
                    "trigger": source_trigger,
                }
                report["branch_retirement"] = {
                    "status": "skipped_pending_cleanup",
                    "task_branch": a.task_branch,
                }
                report["overall_status"] = "published_cleanup_pending"
                print(json.dumps(report, indent=2, ensure_ascii=False))
                print(
                    f"PUBLISHED commit {oid} (receipt {receipt_id}), but candidate checkout release "
                    f"is pending ({blocker}); complete candidate release before closing.",
                    file=sys.stderr,
                )
                sys.exit(3)
    else:
        cand_row = worktree(a.repo, allocation=row["allocation_id"], required=False)
        cand_rv = cand_row.get("record_version") if isinstance(cand_row, dict) else done.get("record_version")
        cand_path = cand_row.get("path") if isinstance(cand_row, dict) else path
        report["candidate_release"] = {
            "status": "cleanup_pending",
            "allocation_id": row["allocation_id"],
            "path": cand_path,
            "record_version": cand_rv,
            "lifecycle": cand_lifecycle,
            "cleanup_result": cleanup_result or "UNCONFIRMED",
            "blocker": cleanup_blocker or "CANDIDATE_NOT_RELEASED",
            "recovery_commands": _candidate_cleanup_recovery_commands(
                a.repo,
                path=str(cand_path),
                record_version=cand_rv if isinstance(cand_rv, int) else None,
                owner=a.owner,
                receipt_id=receipt_id,
                blocker=cleanup_blocker if isinstance(cleanup_blocker, str) else None,
            ),
        }
        report["source_release"] = {
            "status": "waiting_on_candidate_release",
            "trigger": source_trigger,
        }
        report["branch_retirement"] = {
            "status": "skipped_pending_cleanup",
            "task_branch": a.task_branch,
        }
        report["overall_status"] = "published_cleanup_pending"
        print(json.dumps(report, indent=2, ensure_ascii=False))
        print(
            f"PUBLISHED commit {oid} (receipt {receipt_id}), but candidate release is "
            f"{cleanup_result or cand_lifecycle} (blocker={cleanup_blocker}); "
            "NOT fully closed — run the recovery commands above.",
            file=sys.stderr,
        )
        sys.exit(3)

    # Stage 3: Source worktree release verification
    trigger_outcomes: dict[str, dict[str, Any]] = {}
    for item in source_trigger.get("outcomes") or []:
        if isinstance(item, dict) and isinstance(item.get("allocation_id"), str):
            trigger_outcomes[item["allocation_id"]] = item

    source_results: list[dict[str, Any]] = []
    source_pending = False
    for src_id in source_allocations:
        outcome = trigger_outcomes.get(src_id)
        left = worktree(a.repo, allocation=src_id, required=False)
        if left is None:
            source_results.append(
                {
                    "allocation_id": src_id,
                    "status": "released",
                    "trigger_result": (outcome or {}).get("result") or "RELEASED",
                    "release_receipt_id": (outcome or {}).get("release_receipt_id"),
                }
            )
            continue

        outcome_result = (outcome or {}).get("result")
        outcome_blocker = (outcome or {}).get("blocker")
        # Only attempt formal manual owner-release when Controller did not report a retryable/hard blocker
        # and ownership matches; never pass candidate's --publication-receipt-id for a source worktree.
        if (
            left.get("owner") == a.owner
            and left.get("lifecycle") == "HANDOFF_READY"
            and (outcome is None or outcome_result == "ELIGIBLE_MANUAL")
        ):
            rel_base = [
                "release",
                "--repo",
                a.repo,
                "--path",
                left["path"],
                "--expected-record-version",
                str(left["record_version"]),
                "--owner-release",
                a.owner,
            ]
            if has_registered_reproducible_venv(left):
                rel_base.append("--teardown-reproducible-venv")
            dry_code, dry_payload, _ = controller_payload(*rel_base, "--dry-run", allow_error=True)
            if dry_code == 0 and not dry_payload.get("errors"):
                apply_code, apply_payload, _ = controller_payload(*rel_base, allow_error=True)
                if apply_code == 0 and not apply_payload.get("errors"):
                    after = worktree(a.repo, allocation=src_id, required=False)
                    if after is None:
                        source_results.append(
                            {
                                "allocation_id": src_id,
                                "status": "released",
                                "trigger_result": "OWNER_RELEASED",
                                "release_receipt_id": (apply_payload.get("decision") or {}).get(
                                    "release_receipt_id"
                                ),
                            }
                        )
                        continue
                errs = apply_payload.get("errors") or []
                blocker = (errs[0].get("code") if errs and isinstance(errs[0], dict) else None) or "RELEASE_REFUSED"
            else:
                errs = dry_payload.get("errors") or []
                blocker = (errs[0].get("code") if errs and isinstance(errs[0], dict) else None) or "RELEASE_DRY_RUN_REFUSED"
            source_pending = True
            source_results.append(
                {
                    "allocation_id": src_id,
                    "status": "cleanup_pending",
                    "path": left["path"],
                    "record_version": left["record_version"],
                    "owner": left["owner"],
                    "lifecycle": left["lifecycle"],
                    "blocker": blocker,
                    "errors": errs,
                    "recovery_commands": _source_cleanup_recovery_commands(
                        a.repo,
                        path=left["path"],
                        record_version=left.get("record_version"),
                        owner=left["owner"],
                        blocker=blocker,
                    ),
                }
            )
            continue

        source_pending = True
        blocker = outcome_blocker or (
            "OWNER_MISMATCH" if left.get("owner") != a.owner else "SOURCE_NOT_RELEASED"
        )
        source_results.append(
            {
                "allocation_id": src_id,
                "status": "cleanup_pending",
                "path": left["path"],
                "record_version": left["record_version"],
                "owner": left["owner"],
                "lifecycle": left["lifecycle"],
                "blocker": blocker,
                "trigger_outcome": outcome,
                "recovery_commands": _source_cleanup_recovery_commands(
                    a.repo,
                    path=left["path"],
                    record_version=left.get("record_version"),
                    owner=left["owner"],
                    blocker=blocker if isinstance(blocker, str) else None,
                ),
            }
        )

    report["source_release"] = {
        "status": "cleanup_pending" if source_pending else "released",
        "sources": source_results,
    }
    if source_pending:
        report["branch_retirement"] = {
            "status": "skipped_pending_source_release",
            "task_branch": a.task_branch,
        }
        report["overall_status"] = "published_source_cleanup_pending"
        print(json.dumps(report, indent=2, ensure_ascii=False))
        print(
            f"PUBLISHED commit {oid} (receipt {receipt_id}) and released candidate, "
            "but one or more source checkouts remain unclosed; complete source cleanup and "
            "branch retirement using the recovery commands above.",
            file=sys.stderr,
        )
        sys.exit(4)

    # Stage 4: Optional branch retirement verification
    if not a.task_branch:
        report["branch_retirement"] = {"status": "not_requested"}
    else:
        plan_code, plan_payload, _ = controller_payload(
            "branch-retirement-plan",
            "--repo",
            a.repo,
            "--branch",
            a.task_branch,
            "--remote",
            a.remote,
            "--integrated-into",
            a.mainline,
            allow_error=True,
        )
        plan = plan_payload.get("decision") if isinstance(plan_payload.get("decision"), dict) else {}
        if plan_code != 0 or plan_payload.get("errors") or plan.get("code") != "BRANCH_RETIREMENT_READY":
            report["branch_retirement"] = {
                "status": "not_ready",
                "task_branch": a.task_branch,
                "code": plan.get("code"),
                "reason": plan.get("reason"),
                "errors": plan_payload.get("errors"),
            }
            report["overall_status"] = "published_branch_retirement_incomplete"
            print(json.dumps(report, indent=2, ensure_ascii=False))
            print(
                f"PUBLISHED commit {oid} and released worktrees, but branch retirement plan "
                f"for {a.task_branch} was not ready ({plan.get('code') or plan_payload.get('errors')}).",
                file=sys.stderr,
            )
            sys.exit(5)

        sides: dict[str, Any] = {}
        finalizer_cmds = plan.get("finalizer") if isinstance(plan.get("finalizer"), dict) else {}
        for side in ("remote", "local"):
            argv = finalizer_cmds.get(side)
            if not argv:
                sides[side] = {"status": "not_planned"}
                continue
            try:
                retired = finalizer(argv, f"retire_{side}_branch")
            except SystemExit as exc:
                sides[side] = {"status": "failed", "error": str(exc)}
                report["branch_retirement"] = {
                    "status": "failed",
                    "task_branch": a.task_branch,
                    "plan_id": plan.get("plan_id"),
                    "sides": sides,
                }
                report["overall_status"] = "published_branch_retirement_incomplete"
                print(json.dumps(report, indent=2, ensure_ascii=False))
                print(
                    f"PUBLISHED commit {oid} and released worktrees, but {side} branch "
                    f"retirement failed for {a.task_branch}: {exc}",
                    file=sys.stderr,
                )
                sys.exit(5)
            sides[side] = {
                "status": "verified",
                "result": (retired.get("mode_result") or {}).get("result"),
            }
        report["branch_retirement"] = {
            "status": "retired",
            "task_branch": a.task_branch,
            "plan_id": plan.get("plan_id"),
            "sides": sides,
        }

    report["overall_status"] = "closed"
    print(json.dumps(report, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wc-deliver",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {TOOL_VERSION}")
    parser.add_argument("--repo", required=True, help="canonical repository path")
    parser.add_argument("--owner", default="claude-code")
    parser.add_argument("--remote", default="origin")
    commands = parser.add_subparsers(dest="command", required=True)

    s = commands.add_parser("submit")
    s.add_argument("--path", required=True, help="task checkout with its commit at HEAD")
    s.add_argument("--module", default="main")
    s.add_argument("--client-id", default="claude-code")
    s.add_argument("--session-id", required=True, help="governed session that owns the checkout")

    landing = commands.add_parser("land")
    landing.add_argument("--candidate-allocation", required=True)
    landing.add_argument("--tests-receipt-id", required=True)
    landing.add_argument("--tests-evidence-file", help="original test log for a sha256: receipt")
    landing.add_argument("--validation-evidence-id", required=True)
    landing.add_argument("--task-branch", help="retire this branch after landing")
    landing.add_argument("--mainline", default="main")
    landing.add_argument(
        "--reviewed-bounded-snapshot",
        help=(
            "explicit 64-hex Snapshot Runner SHA-256 ONLY after manually reviewing all "
            "evidence gaps of a truncated/partial branch-review"
        ),
    )
    landing.add_argument(
        "--register-reproducible-venv",
        action="store_true",
        help=(
            "explicit opt-in: verify that .venv is the ONLY ignored/untracked entry in the "
            "candidate checkout and is a local non-symlink Python virtualenv (pyvenv.cfg), "
            "then register it via Worktree Controller resource-register --kind python-venv "
            "--reproducible --teardown-policy on-release before integration-validate"
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    a = parser.parse_args(argv)
    a.repo = str(Path(a.repo).resolve())
    if a.command == "submit":
        a.path = str(Path(a.path).resolve())
        submit(a)
    else:
        land(a)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
