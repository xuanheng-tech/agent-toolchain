"""Read-only deployed workflow and instruction diagnostics; never activates a tool."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from contextlib import suppress
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import tomllib
from typing import Any

# INTEGRATION-ADAPTER: workflow-deployment-health (single site; read-only installed runtime probes)
from . import __version__ as _AT_VERSION
from . import research_guard as _research_guard
from . import tool_skill_sync as sync

WC_CONSUMER_TARGETS: tuple[str, ...] = (
    ".local/bin/codex-worktree",
    ".local/bin/codex-worktree-session-end",
    "bin/codex-worktree-writer-lease",
    "bin/claude-worktree-hook",
    "bin/claude-worktree",
    "bin/grok-worktree-hook",
    "bin/codex-worktree-hook",
    "bin/agy-worktree-hook",
)
AT_CONSOLE_SCRIPTS: tuple[str, ...] = (
    "tool-skill-sync",
    "tool-temp-dir",
    "wc-deliver",
    "research-workspace",
    "agent-session",
)


def _section_status(errors: list[str], warnings: list[str]) -> str:
    if errors:
        return "FAIL"
    if warnings:
        return "WARN"
    return "PASS"


def readonly_git(repo: Path, *arguments: str) -> str:
    result = sync.run(
        ["git", "-c", "core.fsmonitor=false", "-C", str(repo), *arguments],
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1"),
    )
    if result.returncode:
        raise sync.SyncError(f"read-only Git observation failed: {repo}")
    return result.stdout.strip()


def fingerprint(value: Any) -> str:
    return hashlib.sha256(sync.canonical_json(value)).hexdigest()


def file_identity(path: Path) -> dict[str, Any]:
    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        raise sync.SyncError(f"instruction is not a regular file: {path}")
    content = resolved.read_bytes()
    content.decode("utf-8")
    return {
        "path": str(path),
        "real_path": str(resolved),
        "sha256": hashlib.sha256(content).hexdigest(),
        "bytes": len(content),
    }


def installed_tool(
    sources: sync.Sources,
    tool: str,
    agents_root: Path,
    bin_dir: Path | None,
    hooks_dir: Path,
) -> dict[str, Any]:
    return sync.check_tool_deployment(sources, tool, agents_root, bin_dir, hooks_dir)


def controller_commit(runtime: Path) -> str:
    label = runtime.parent.name
    if sync.FULL_GIT_OID.fullmatch(label):
        return label
    origins = list(runtime.glob("lib/python*/site-packages/worktree_controller-*.dist-info/direct_url.json"))
    if (
        not 7 <= len(label) < 40
        or any(char not in "0123456789abcdef" for char in label)
        or len(origins) != 1
    ):
        raise sync.SyncError("active runtime does not identify a full pinned commit")
    origin = json.loads(origins[0].read_text(encoding="utf-8"))
    vcs = origin.get("vcs_info") if isinstance(origin, dict) else None
    commit = vcs.get("commit_id") if isinstance(vcs, dict) else None
    if (
        not isinstance(commit, str)
        or not sync.FULL_GIT_OID.fullmatch(commit)
        or not commit.startswith(label)
        or vcs.get("vcs") != "git"
        or vcs.get("requested_revision") not in (label, commit)
    ):
        raise sync.SyncError("active runtime does not identify a full pinned commit")
    return commit


def controller_source(runtime: Path, commit: str, legacy: Path) -> tuple[Path, dict[str, Any] | None]:
    """Consume the installer's public source locator; absence keeps the legacy source."""
    manifest = runtime / "controller-source.json"
    if not manifest.exists() and not manifest.is_symlink():
        return legacy, None
    sync.require_owned_regular(manifest, "Controller runtime source manifest")
    if manifest.stat().st_mode & 0o022 or manifest.stat().st_size > 65536:
        raise sync.SyncError("Controller runtime source manifest is writable by others or oversized")
    value = sync.read_json(manifest)
    expected = {
        "schema_version",
        "contract",
        "commit",
        "source_repository",
        "git_common_dir",
        "root_commit",
        "contract_sha256",
        "skill_sha256",
    }
    if (
        set(value) != expected
        or type(value.get("schema_version")) is not int
        or value["schema_version"] != 1
        or value.get("contract") != "controller-runtime-source/v1"
        or value.get("commit") != commit
        or not isinstance(value.get("root_commit"), str)
        or not sync.FULL_GIT_OID.fullmatch(value["root_commit"])
    ):
        raise sync.SyncError("Controller runtime source manifest identity is invalid")
    locations = []
    for key in ("source_repository", "git_common_dir"):
        raw = value.get(key)
        if not isinstance(raw, str) or not Path(raw).is_absolute():
            raise sync.SyncError("Controller source locator must be an absolute path")
        path = Path(raw)
        if path.resolve(strict=True) != path:
            raise sync.SyncError("Controller source locator must be canonical")
        sync.require_owned_directory(path)
        locations.append(path)
    repository, common = locations
    if (
        Path(readonly_git(repository, "rev-parse", "--show-toplevel")).resolve() != repository
        or Path(readonly_git(repository, "rev-parse", "--path-format=absolute", "--git-common-dir")).resolve() != common
        or readonly_git(repository, "rev-list", "--max-parents=0", commit).splitlines() != [value["root_commit"]]
    ):
        raise sync.SyncError("Controller source repository identity changed")
    return repository, {
        **file_identity(manifest),
        "contract_sha256": value["contract_sha256"],
        "skill_sha256": value["skill_sha256"],
    }


def controller_state(
    requirements: dict[str, Any],
    entrypoint: Path | None,
    runtime_root: Path,
    source_repo: Path,
    agents_root: Path,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "tool": "worktree-controller",
        "status": "FAIL",
        "errors": [],
        "source_repo": str(source_repo),
        "source_is_candidate": True,
    }
    try:
        sync.validate_controller_requirements(requirements)
        entry = entrypoint or (Path(shutil.which("worktree-controller")) if shutil.which("worktree-controller") else None)
        if entry is None:
            raise sync.SyncError("worktree-controller is not installed")
        active = runtime_root / "active"
        runtime = active.resolve(strict=True)
        environment = dict(
            os.environ,
            PYTHONDONTWRITEBYTECODE="1",
            GIT_OPTIONAL_LOCKS="0",
            GIT_NO_REPLACE_OBJECTS="1",
        )
        command = sync.run([str(entry), "capabilities", "--json"], env=environment)
        if command.returncode != 0:
            raise sync.SyncError("installed Controller capabilities probe failed")
        envelope = json.loads(command.stdout)
        if not isinstance(envelope, dict) or envelope.get("errors") or not isinstance(envelope.get("decision"), dict):
            raise sync.SyncError("Controller returned invalid capability evidence")
        caps = envelope["decision"]
        result.update(
            entrypoint=str(entry),
            software_version=envelope.get("tool_version"),
            cli_contract_version=caps.get("contract_version"),
            capabilities_version=caps.get("capabilities_version"),
            storage_layout_version=caps.get("storage_layout_version"),
        )
        for key, allowed_key in [
            ("contract_version", "cli_contract_versions"),
            ("storage_layout_version", "storage_layout_versions"),
        ]:
            if type(caps.get(key)) is not int or caps.get(key) not in requirements[allowed_key]:
                result["errors"].append(f"unreviewed {key}: {caps.get(key)}")
        # Backward-compatible capability minimum: accept observed >= expected.
        for name, expected in requirements.get("capability_versions", {}).items():
            if type(caps.get(name)) is not int or caps.get(name) < expected:
                result["errors"].append(f"{name}: expected >= {expected}, observed {caps.get(name)}")
        result["capability_versions"] = {
            name: caps.get(name) for name in requirements.get("capability_versions", {})
        }
        result["_observed_capabilities"] = {
            str(k): v for k, v in caps.items() if type(v) is int
        }
        result["active_runtime"] = str(runtime)
        contracts = list(runtime.glob("lib/python*/site-packages/worktree_controller/tool_cli_contract.json"))
        if len(contracts) != 1:
            raise sync.SyncError("active Controller frozen contract is missing/ambiguous")
        contract = json.loads(contracts[0].read_text(encoding="utf-8"))
        for name in dict.fromkeys((
            "contract_version",
            "capabilities_version",
            "storage_layout_version",
            *requirements.get("capability_versions", {}),
        )):
            if caps.get(name) != contract.get(name):
                result["errors"].append(f"runtime/frozen contract disagree: {name}")
        if envelope.get("tool_version") != contract.get("tool_version"):
            result["errors"].append("software version differs from frozen runtime contract")
        result["frozen_contract_sha256"] = sync.sha256_file(contracts[0])
        result["artifact_verification"] = sync.verify_installed_record(runtime)
        # The active pinned commit is independent of the currently edited source checkout.
        commit = controller_commit(runtime)
        result["active_commit"] = commit
        source_repo, source_manifest = controller_source(runtime, commit, source_repo)
        result["source_repo"] = str(source_repo)
        result["source_selection"] = "runtime-source-manifest" if source_manifest else "legacy-source-root"
        if source_manifest:
            result["source_manifest"] = source_manifest
            if source_manifest["contract_sha256"] != result["frozen_contract_sha256"]:
                result["errors"].append("runtime source manifest contract hash differs from installed contract")
        observed = sync.run(["git", "-C", str(source_repo), "show", f"{commit}:tool_cli_contract.json"], env=environment)
        if observed.returncode != 0 or hashlib.sha256(observed.stdout.encode()).hexdigest() != result["frozen_contract_sha256"]:
            result["errors"].append("frozen contract does not match active commit")
        result["source_head"] = sync.git_head(source_repo)
        result["source_dirty"] = sync.git_dirty(source_repo)
        skill = agents_root / "skills/worktree-lifecycle/SKILL.md"
        result["installed_skill"] = file_identity(skill)
        if source_manifest and source_manifest["skill_sha256"] != result["installed_skill"]["sha256"]:
            result["errors"].append("runtime source manifest Skill hash differs from installed Skill")
        published_skill = sync.run(
            ["git", "-C", str(source_repo), "show", f"{commit}:skills/worktree-lifecycle/SKILL.md"],
            env=environment,
        )
        if (
            published_skill.returncode != 0
            or hashlib.sha256(published_skill.stdout.encode()).hexdigest() != result["installed_skill"]["sha256"]
        ):
            result["errors"].append("installed worktree-lifecycle Skill differs from active commit; coordinate with WC owner")
        if active.resolve(strict=True) != runtime:
            result["errors"].append("Controller active runtime changed during observation; retry read-only check")
        if source_manifest:
            manifest_path = runtime / "controller-source.json"
            sync.require_owned_regular(manifest_path, "Controller runtime source manifest")
            if (
                manifest_path.stat().st_mode & 0o022
                or manifest_path.stat().st_size > 65536
                or sync.sha256_file(manifest_path) != source_manifest["sha256"]
            ):
                result["errors"].append("Controller source manifest changed during observation; retry read-only check")
        result["status"] = "FAIL" if result["errors"] else "PASS"
    except (OSError, ValueError, KeyError, TypeError, sync.SyncError, subprocess.SubprocessError) as exc:
        result["errors"].append(str(exc))
    return result


def chosen_instruction(directory: Path, fallbacks: list[str]) -> Path | None:
    for name in ("AGENTS.override.md", "AGENTS.md", *fallbacks):
        if Path(name).name != name:
            raise sync.SyncError("instruction fallback must be a filename")
        candidate = directory / name
        if candidate.is_file() and candidate.stat().st_size:
            return candidate
    return None


def _check_per_skill_client_exposure(
    client_label: str,
    client_skills_dir: Path,
    shared_skills_dir: Path,
    warnings: list[str],
    *,
    expected_skills: Sequence[str] | None = None,
    native_shared_root: bool = False,
) -> None:
    if client_skills_dir.is_symlink() and not client_skills_dir.exists():
        warnings.append(f"{client_label} personal skills link is broken")
        return
    if not client_skills_dir.exists():
        return
    if client_skills_dir.resolve() == shared_skills_dir.resolve():
        if (shared_skills_dir / "synced").exists():
            warnings.append(f"{client_label}-synced skills leak into the shared personal skills root")
        return
    if native_shared_root:
        # Native clients (Cursor, Qoder) discover ~/.agents/skills directly without per-skill symlinks.
        # Only report broken or invalid entries that could shadow shared skills.
        if client_skills_dir.is_dir():
            for entry in sorted(client_skills_dir.iterdir()):
                if entry.is_symlink() and not entry.exists():
                    warnings.append(f"{client_label} personal skill link is broken: {entry.name}")
        return
    if expected_skills is not None:
        # Narrowly scoped link clients (e.g. QoderCN) intentionally expose only managed workflow skills,
        # never bulk-exposing every personal skill from ~/.agents/skills.
        if client_skills_dir.is_dir():
            for entry in sorted(client_skills_dir.iterdir()):
                if entry.is_symlink() and not entry.exists():
                    warnings.append(f"{client_label} personal skill link is broken: {entry.name}")
        for skill_name in expected_skills:
            shared_doc = shared_skills_dir / skill_name / "SKILL.md"
            if not shared_doc.is_file():
                continue
            exposed = client_skills_dir / skill_name / "SKILL.md"
            if not exposed.is_file() or exposed.resolve() != shared_doc.resolve():
                warnings.append(f"{client_label} skills do not expose managed skill {skill_name}")
        return
    for path in sorted(shared_skills_dir.glob("*/SKILL.md")):
        exposed = client_skills_dir / path.parent.name / "SKILL.md"
        if not exposed.is_file() or exposed.resolve() != path.resolve():
            warnings.append(f"{client_label} skills do not expose shared skill {path.parent.name}")


def _inspect_optional_clients(
    agents_root: Path,
    home_dir: Path,
    warnings: list[str],
    references: list[dict[str, Any]],
) -> None:
    shared_skills = agents_root / "skills"
    # Gemini CLI reads ~/.gemini/config/skills.json (skill roots / user config) & ~/.gemini/AGENTS.md
    gemini_home = home_dir / ".gemini"
    if gemini_home.is_dir():
        gemini_agents = gemini_home / "AGENTS.md"
        if gemini_agents.is_file():
            references.append(file_identity(gemini_agents))
        gemini_skills_cfg = gemini_home / "config" / "skills.json"
        if gemini_skills_cfg.is_file():
            references.append(file_identity(gemini_skills_cfg))

    # Native shared-root clients (Cursor, Qoder) read ~/.agents/skills directly;
    # QoderCN uses per-skill links restricted to managed workflow skills.
    for label, client_dir, native_shared, scoped_skills in (
        ("Cursor", home_dir / ".cursor", True, None),
        ("Qoder", home_dir / ".qoder", True, None),
        ("QoderCN", home_dir / ".qoder-cn", False, sync.MANAGED_SKILL_NAMES),
    ):
        if client_dir.is_dir():
            agent_file = client_dir / "AGENTS.md"
            if agent_file.is_file():
                references.append(file_identity(agent_file))
            _check_per_skill_client_exposure(
                label,
                client_dir / "skills",
                shared_skills,
                warnings,
                expected_skills=scoped_skills,
                native_shared_root=native_shared,
            )


def instruction_state(
    repo: Path | None,
    agents_root: Path,
    codex_home: Path,
    claude_home: Path | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "files": [],
        "warnings": [],
        "errors": [],
        "pending_checkouts": [],
        "session_reload": "reread changed files; the checker cannot verify model context",
    }
    try:
        config_path = codex_home / "config.toml"
        config = tomllib.loads(config_path.read_text()) if config_path.is_file() else {}
        limit = config.get("project_doc_max_bytes", 32768)
        fallbacks = config.get("project_doc_fallback_filenames", [])
        if (
            type(limit) is not int
            or limit <= 0
            or not isinstance(fallbacks, list)
            or any(not isinstance(name, str) or not name for name in fallbacks)
        ):
            raise sync.SyncError("invalid instruction discovery configuration")
        result["configured_limit_bytes"] = limit
        paths: list[Path] = []
        global_path = chosen_instruction(codex_home, [])
        if global_path is not None:
            paths.append(global_path)
        if repo is not None:
            cwd = repo.resolve(strict=True)
            top = Path(readonly_git(cwd, "rev-parse", "--show-toplevel"))
            if not cwd.is_relative_to(top):
                raise sync.SyncError("requested directory is outside resolved checkout")
            for directory in [
                top,
                *[top.joinpath(*cwd.relative_to(top).parts[:n]) for n in range(1, len(cwd.relative_to(top).parts) + 1)],
            ]:
                candidate = chosen_instruction(directory, fallbacks)
                if candidate is not None:
                    paths.append(candidate)
            result["checkout"] = str(top)
            result["checkout_head"] = sync.git_head(top)
            raw = readonly_git(top, "worktree", "list", "--porcelain")
            checkouts = [Path(line[9:]) for line in raw.splitlines() if line.startswith("worktree ")]
            if checkouts:
                result["canonical"] = str(checkouts[0])
            reference_names = ("CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md")
            instruction_names = ["AGENTS.override.md", "AGENTS.md", *fallbacks, *reference_names]
            for checkout in checkouts[:64]:
                if not checkout.is_dir():
                    continue
                modified = readonly_git(
                    checkout,
                    "status",
                    "--porcelain=v1",
                    "--untracked-files=all",
                    "--",
                    *instruction_names,
                )
                if modified:
                    result["pending_checkouts"].append({"checkout": str(checkout), "changes": modified.splitlines()})
            if len(checkouts) > 64:
                result["warnings"].append("instruction checkout inventory truncated at 64")
            if result["pending_checkouts"]:
                result["warnings"].append("uncommitted instruction changes are not integrated main")
            if checkouts and top != checkouts[0]:
                # Live governance must invalidate the fingerprint even when the branch copy stays old.
                canonical_paths = [checkouts[0] / name for name in reference_names]
                canonical_agent = chosen_instruction(checkouts[0], fallbacks)
                if canonical_agent is not None:
                    canonical_paths.insert(0, canonical_agent)
                result["canonical_references"] = [file_identity(path) for path in canonical_paths if path.is_file()]
                local_agent = chosen_instruction(top, fallbacks)
                if canonical_agent and local_agent and sync.sha256_file(canonical_agent) != sync.sha256_file(local_agent):
                    result["warnings"].append("checkout AGENTS differs from canonical; review live governance without overwriting branch rules")
            for name in reference_names:
                candidate = top / name
                if candidate.is_file():
                    result.setdefault("references", []).append(file_identity(candidate))
        result["files"] = [file_identity(path) for path in paths]
        result["total_bytes"] = sum(item["bytes"] for item in result["files"])
        if result["total_bytes"] > limit:
            result["errors"].append("instruction chain exceeds configured discovery byte limit")
        shared_skills = agents_root / "skills"
        result["skills"] = [
            file_identity(path) for path in sorted(shared_skills.glob("*/SKILL.md")) if path.is_file()
        ]
        claude_home = claude_home if claude_home is not None else codex_home.parent / ".claude"
        _check_per_skill_client_exposure("Claude", claude_home / "skills", shared_skills, result["warnings"])
        bridge = claude_home / "CLAUDE.md"
        if bridge.is_file():
            result.setdefault("references", []).append(file_identity(bridge))
        _inspect_optional_clients(agents_root, codex_home.parent, result["warnings"], result.setdefault("references", []))
    except (OSError, ValueError, TypeError, sync.SyncError, subprocess.SubprocessError) as exc:
        result["errors"].append(str(exc))
    result["status"] = "FAIL" if result["errors"] else "PASS"
    return result


def research_workspace_state(
    *,
    home_dir: Path,
    bwrap_bin: Path = Path("/usr/bin/bwrap"),
    state_root: Path | None = None,
) -> dict[str, Any]:
    """Read-only Research Workspace runtime health check (never creates or mutates files)."""
    ws_state_root = (
        state_root
        if state_root is not None
        else home_dir / ".local" / "state" / "agent-toolchain" / "research-workspaces" / "v1"
    )
    errors: list[str] = []
    warnings: list[str] = []

    state_present = ws_state_root.exists() or ws_state_root.is_symlink()
    state_info: dict[str, Any] = {
        "path": str(ws_state_root),
        "present": state_present,
        "mode_ok": None,
        "authority_key_ok": None,
    }
    if state_present:
        try:
            st = ws_state_root.lstat()
        except OSError as exc:
            errors.append(f"Research Workspace state root unreadable: {exc}")
            state_info["mode_ok"] = False
        else:
            mode_ok = (
                not stat.S_ISLNK(st.st_mode)
                and stat.S_ISDIR(st.st_mode)
                and st.st_uid == os.getuid()
                and stat.S_IMODE(st.st_mode) == 0o700
            )
            state_info["mode_ok"] = mode_ok
            if not mode_ok:
                errors.append(
                    f"Research Workspace state root must be a UID-owned 0700 directory: {ws_state_root}"
                )
            key_path = ws_state_root / ".authority.key"
            if key_path.exists() or key_path.is_symlink():
                try:
                    kst = key_path.lstat()
                    key_ok = (
                        not stat.S_ISLNK(kst.st_mode)
                        and stat.S_ISREG(kst.st_mode)
                        and kst.st_uid == os.getuid()
                        and stat.S_IMODE(kst.st_mode) == 0o600
                        and kst.st_size == 32
                    )
                except OSError:
                    key_ok = False
                state_info["authority_key_ok"] = key_ok
                if not key_ok:
                    errors.append(f"Research Workspace authority key permissions/size invalid: {key_path}")
            sessions_dir = ws_state_root / "sessions"
            if sessions_dir.exists() or sessions_dir.is_symlink():
                try:
                    sst = sessions_dir.lstat()
                    sess_ok = (
                        not stat.S_ISLNK(sst.st_mode)
                        and stat.S_ISDIR(sst.st_mode)
                        and sst.st_uid == os.getuid()
                        and stat.S_IMODE(sst.st_mode) == 0o700
                    )
                except OSError:
                    sess_ok = False
                if not sess_ok:
                    errors.append(
                        f"Research Workspace sessions directory must be UID-owned 0700: {sessions_dir}"
                    )

    bwrap_info: dict[str, Any] = {
        "path": str(bwrap_bin),
        "present": False,
        "executable": False,
        "root_owned": False,
        "safe_mode": False,
    }
    try:
        bst = bwrap_bin.lstat()
    except OSError:
        if state_present:
            errors.append(f"bwrap binary missing at {bwrap_bin} while Research Workspace state exists")
        else:
            warnings.append(f"bwrap binary not found at {bwrap_bin} (required for Research Workspace)")
    else:
        bwrap_info["present"] = True
        is_reg = not stat.S_ISLNK(bst.st_mode) and stat.S_ISREG(bst.st_mode)
        root_owned = bst.st_uid == 0
        safe_mode = (bst.st_mode & 0o022) == 0
        executable = is_reg and os.access(bwrap_bin, os.X_OK)
        bwrap_info.update(
            executable=executable,
            root_owned=root_owned,
            safe_mode=safe_mode,
        )
        if not is_reg or not root_owned or not safe_mode or not executable:
            errors.append(
                f"bwrap binary at {bwrap_bin} failed safety check "
                f"(regular={is_reg}, root_owned={root_owned}, safe_mode={safe_mode}, executable={executable})"
            )

    qcn_skills = home_dir / ".qoder-cn" / "skills"
    expected_qcn = set(sync.MANAGED_SKILL_NAMES)
    qcn_info: dict[str, Any] = {
        "present": False,
        "expected_count": len(expected_qcn),
        "entries": [],
        "unexpected": [],
    }
    if qcn_skills.exists() or qcn_skills.is_symlink():
        qcn_info["present"] = True
        if qcn_skills.is_symlink() or not qcn_skills.is_dir():
            errors.append("QoderCN skills path must be a real directory with strictly managed skill links")
        else:
            entries = sorted(entry.name for entry in qcn_skills.iterdir())
            unexpected = sorted(set(entries) - expected_qcn)
            qcn_info["entries"] = entries
            qcn_info["unexpected"] = unexpected
            if unexpected:
                errors.append(
                    "QoderCN skills contain unauthorized extra entries "
                    f"(strictly {len(expected_qcn)} managed links allowed): {', '.join(unexpected)}"
                )

    hooks_path = home_dir / ".gemini" / "config" / "hooks.json"
    agy_hook_info: dict[str, Any] = {
        "path": str(hooks_path),
        "hooks_file_present": False,
        "registered": False,
        "enabled": None,
        "matcher_ok": None,
        "executable": None,
        "executable_ok": None,
    }
    if hooks_path.exists() or hooks_path.is_symlink():
        agy_hook_info["hooks_file_present"] = True
        try:
            hst = hooks_path.lstat()
            if (
                stat.S_ISLNK(hst.st_mode)
                or not stat.S_ISREG(hst.st_mode)
                or not _research_guard.is_safe_owner_and_mode(hst, allow_root=False)
            ):
                errors.append(f"AGY hooks.json ownership/permissions unsafe: {hooks_path}")
            else:
                hooks_data = json.loads(hooks_path.read_text(encoding="utf-8"))
                if not isinstance(hooks_data, dict):
                    errors.append(f"AGY hooks.json is not a JSON object: {hooks_path}")
                elif "research-workspace-guard" in hooks_data:
                    agy_hook_info["registered"] = True
                    entry = hooks_data["research-workspace-guard"]
                    if not isinstance(entry, dict):
                        errors.append("AGY research-workspace-guard hook entry is not a JSON object")
                    else:
                        enabled = entry.get("enabled", True)
                        enabled_ok = type(enabled) is bool and enabled
                        agy_hook_info["enabled"] = enabled_ok
                        if not enabled_ok:
                            errors.append("AGY research-workspace-guard hook is disabled in hooks.json")
                        pre_entries = entry.get("PreToolUse")
                        found_exe: Path | None = None
                        if isinstance(pre_entries, list):
                            for item in pre_entries:
                                if not isinstance(item, dict) or item.get("matcher") not in ("*", ""):
                                    continue
                                handlers = item.get("hooks")
                                if not isinstance(handlers, list):
                                    continue
                                for handler in handlers:
                                    if not isinstance(handler, dict):
                                        continue
                                    if handler.get("type", "command") != "command":
                                        continue
                                    cmd = handler.get("command")
                                    if (
                                        isinstance(cmd, str)
                                        and cmd.strip()
                                        and not re.search(r"[;&|<>\x60$\n\r\x00]", cmd)
                                    ):
                                        tokens = shlex.split(cmd)
                                        if len(tokens) == 2 and tokens[1] == "guard-hook":
                                            found_exe = Path(tokens[0])
                                            break
                                if found_exe is not None:
                                    break
                        agy_hook_info["matcher_ok"] = found_exe is not None
                        if found_exe is None:
                            errors.append(
                                "AGY research-workspace-guard hook lacks a broad ('*'/'') PreToolUse guard-hook command"
                            )
                        else:
                            agy_hook_info["executable"] = str(found_exe)
                            exe_ok = False
                            if found_exe.is_absolute():
                                try:
                                    exe_real = found_exe.resolve(strict=True)
                                    est = exe_real.stat()
                                    exe_ok = (
                                        stat.S_ISREG(est.st_mode)
                                        and os.access(exe_real, os.X_OK)
                                        and _research_guard.is_safe_owner_and_mode(est, allow_root=True)
                                    )
                                except OSError:
                                    exe_ok = False
                            agy_hook_info["executable_ok"] = exe_ok
                            if not exe_ok:
                                errors.append(f"AGY research-workspace-guard executable invalid: {found_exe}")
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            errors.append(f"AGY hooks.json inspection failed: {exc}")

    gov_root = home_dir / ".local" / "state" / "agent-toolchain" / "governance" / "v1"
    gov_present = gov_root.exists() or gov_root.is_symlink()
    gov_info: dict[str, Any] = {
        "path": str(gov_root),
        "present": gov_present,
        "mode_ok": None,
        "authority_key_ok": None,
    }
    if gov_present:
        try:
            gst = gov_root.lstat()
        except OSError as exc:
            errors.append(f"Governance state root unreadable: {exc}")
            gov_info["mode_ok"] = False
        else:
            gmode_ok = (
                not stat.S_ISLNK(gst.st_mode)
                and stat.S_ISDIR(gst.st_mode)
                and gst.st_uid == os.getuid()
                and stat.S_IMODE(gst.st_mode) == 0o700
            )
            gov_info["mode_ok"] = gmode_ok
            if not gmode_ok:
                errors.append(f"Governance state root must be a UID-owned 0700 directory: {gov_root}")
            gkey = gov_root / ".authority.key"
            if gkey.exists() or gkey.is_symlink():
                try:
                    gkst = gkey.lstat()
                    gkey_ok = (
                        not stat.S_ISLNK(gkst.st_mode)
                        and stat.S_ISREG(gkst.st_mode)
                        and gkst.st_uid == os.getuid()
                        and stat.S_IMODE(gkst.st_mode) == 0o600
                        and gkst.st_size == 32
                    )
                except OSError:
                    gkey_ok = False
                gov_info["authority_key_ok"] = gkey_ok
                if not gkey_ok:
                    errors.append(f"Governance authority key permissions/size invalid: {gkey}")

    jobs_root = home_dir / ".local" / "state" / "agent-toolchain" / "research-jobs" / "v1"
    jobs_present = jobs_root.exists() or jobs_root.is_symlink()
    jobs_info: dict[str, Any] = {
        "path": str(jobs_root),
        "present": jobs_present,
        "mode_ok": None,
        "authority_key_ok": None,
    }
    if jobs_present:
        try:
            jst = jobs_root.lstat()
        except OSError as exc:
            errors.append(f"Research Jobs state root unreadable: {exc}")
            jobs_info["mode_ok"] = False
        else:
            jmode_ok = (
                not stat.S_ISLNK(jst.st_mode)
                and stat.S_ISDIR(jst.st_mode)
                and jst.st_uid == os.getuid()
                and stat.S_IMODE(jst.st_mode) == 0o700
            )
            jobs_info["mode_ok"] = jmode_ok
            if not jmode_ok:
                errors.append(f"Research Jobs state root must be a UID-owned 0700 directory: {jobs_root}")
            jkey = jobs_root / ".authority.key"
            if jkey.exists() or jkey.is_symlink():
                try:
                    jkst = jkey.lstat()
                    jkey_ok = (
                        not stat.S_ISLNK(jkst.st_mode)
                        and stat.S_ISREG(jkst.st_mode)
                        and jkst.st_uid == os.getuid()
                        and stat.S_IMODE(jkst.st_mode) == 0o600
                        and jkst.st_size == 32
                    )
                except OSError:
                    jkey_ok = False
                jobs_info["authority_key_ok"] = jkey_ok
                if not jkey_ok:
                    errors.append(f"Research Jobs authority key permissions/size invalid: {jkey}")

    return {
        "status": "FAIL" if errors else "PASS",
        "bwrap": bwrap_info,
        "state_dir": state_info,
        "governance_dir": gov_info,
        "jobs_dir": jobs_info,
        "qoder_cn": qcn_info,
        "agy_hook": agy_hook_info,
        "warnings": warnings,
        "errors": errors,
    }


def _parse_consumer_requirements_ast(source_text: str) -> dict[str, int] | None:
    """Safely extract CONTROLLER_REQUIREMENTS dict via AST without executing the consumer script."""
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "CONTROLLER_REQUIREMENTS":
                    try:
                        val = ast.literal_eval(node.value)
                    except (ValueError, SyntaxError):
                        return None
                    if isinstance(val, dict):
                        caps = val.get("capability_versions")
                        if isinstance(caps, dict):
                            return {str(k): int(v) for k, v in caps.items() if isinstance(v, int)}
                        return {str(k): int(v) for k, v in val.items() if isinstance(v, int)}
    return None


def toolchain_self_state(
    catalog_repo: Path | None,
    *,
    home_dir: Path,
    bin_dir: Path | None = None,
) -> dict[str, Any]:
    """Read-only self-check of installed coding-agent-toolchain package, entrypoints, and guard protocol."""
    errors: list[str] = []
    warnings: list[str] = []
    installed_ver: str | None = _AT_VERSION
    try:
        installed_ver = importlib.metadata.version("coding-agent-toolchain")
    except importlib.metadata.PackageNotFoundError:
        installed_ver = _AT_VERSION

    search_dirs: list[Path] = []
    if bin_dir is not None:
        search_dirs.append(bin_dir)
    search_dirs.extend([home_dir / ".local" / "bin", home_dir / "bin"])

    entrypoints: dict[str, dict[str, Any]] = {}
    resolved_parents: set[str] = set()
    rw_bin_found: Path | None = None
    any_installed_under_home = False

    for script in AT_CONSOLE_SCRIPTS:
        found: Path | None = None
        for d in search_dirs:
            cand = d / script
            if cand.exists() or cand.is_symlink():
                found = cand
                any_installed_under_home = True
                break
        if found is None:
            entrypoints[script] = {"present": False, "path": None, "realpath": None}
            continue
        try:
            real = found.resolve(strict=True)
            st = real.stat()
            ok_exec = stat.S_ISREG(st.st_mode) and os.access(real, os.X_OK)
        except OSError:
            real = None
            ok_exec = False
        entrypoints[script] = {
            "present": True,
            "path": str(found),
            "realpath": str(real) if real else None,
            "executable": ok_exec,
        }
        if not ok_exec:
            errors.append(f"AT entrypoint is missing target or not executable: {found}")
        elif real is not None:
            resolved_parents.add(str(real.parent))
            if script == "research-workspace":
                rw_bin_found = found

    if any_installed_under_home:
        missing_scripts = [s for s, info in entrypoints.items() if not info["present"]]
        if missing_scripts:
            errors.append(f"AT console scripts missing under user bin dirs: {', '.join(missing_scripts)}")
        # Check ~/bin vs ~/.local/bin alignment for research-workspace and agent-session when both exist.
        for mirror_name in ("research-workspace", "agent-session"):
            p_bin = home_dir / "bin" / mirror_name
            p_loc = home_dir / ".local" / "bin" / mirror_name
            if (p_bin.exists() or p_bin.is_symlink()) and (p_loc.exists() or p_loc.is_symlink()):
                try:
                    if p_bin.resolve(strict=True) != p_loc.resolve(strict=True):
                        errors.append(f"AT entrypoint split between ~/bin/{mirror_name} and ~/.local/bin/{mirror_name}")
                except OSError:
                    errors.append(f"AT entrypoint broken symlink for {mirror_name}")
        if len(resolved_parents) > 1:
            warnings.append(f"AT console scripts resolve to multiple bin directories: {sorted(resolved_parents)}")

    proto_info: dict[str, Any] = {"checked": False, "ok": None, "tool_version": None}
    if rw_bin_found is not None:
        try:
            probe_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            proc = subprocess.run(
                [str(rw_bin_found), "guard-hook", "--protocol-check"],
                capture_output=True,
                text=True,
                env=probe_env,
                timeout=5.0,
                check=False,
            )
            proto_info["checked"] = True
            if proc.returncode != 0:
                proto_info["ok"] = False
                errors.append(f"research-workspace guard-hook --protocol-check failed (rc={proc.returncode})")
            else:
                pdata = json.loads(proc.stdout)
                proto_info["ok"] = bool(pdata.get("ok") is True)
                proto_info["tool_version"] = pdata.get("tool_version")
                if not proto_info["ok"]:
                    errors.append("research-workspace guard-hook --protocol-check returned ok!=true")
                elif installed_ver and pdata.get("tool_version") != installed_ver:
                    warnings.append(
                        f"guard-hook tool_version ({pdata.get('tool_version')}) differs from loaded package ({installed_ver})"
                    )
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            proto_info["checked"] = True
            proto_info["ok"] = False
            errors.append(f"guard-hook --protocol-check error: {exc}")

    source_candidate: dict[str, Any] = {"present": False, "repo": None, "version": None, "head": None, "dirty": None}
    if catalog_repo is not None:
        pyproject = catalog_repo / "pyproject.toml"
        if pyproject.is_file():
            try:
                py_data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
                proj = py_data.get("project") if isinstance(py_data, dict) else None
                if isinstance(proj, dict) and proj.get("name") == "coding-agent-toolchain":
                    src_ver = str(proj.get("version") or "")
                    head_oid = readonly_git(catalog_repo, "rev-parse", "HEAD")
                    dirty = bool(readonly_git(catalog_repo, "status", "--porcelain"))
                    source_candidate = {
                        "present": True,
                        "repo": str(catalog_repo),
                        "version": src_ver,
                        "head": head_oid,
                        "dirty": dirty,
                    }
                    if dirty or (src_ver and installed_ver and src_ver != installed_ver):
                        warnings.append(
                            f"candidate_unactivated: source repo {catalog_repo} (version={src_ver}, dirty={dirty}) "
                            f"differs from installed coding-agent-toolchain {installed_ver}"
                        )
            except (OSError, tomllib.TOMLDecodeError, sync.SyncError):
                pass

    return {
        "status": _section_status(errors, warnings),
        "installed_version": installed_ver,
        "entrypoints": entrypoints,
        "guard_protocol": proto_info,
        "source_candidate": source_candidate,
        "warnings": warnings,
        "errors": errors,
    }


def controller_consumer_state(
    controller_result: dict[str, Any],
    *,
    home_dir: Path,
) -> dict[str, Any]:
    """Read-only drift check between WC core active_commit and installed consumer hooks/shims."""
    errors: list[str] = []
    warnings: list[str] = []

    active_commit = controller_result.get("active_commit")
    source_repo_raw = controller_result.get("source_repo")
    source_repo = Path(str(source_repo_raw)) if isinstance(source_repo_raw, str) and source_repo_raw else None
    source_head: str | None = None
    active_expected_sha: str | None = None
    source_head_sha: str | None = None

    if source_repo is not None and source_repo.is_dir():
        try:
            source_head = readonly_git(source_repo, "rev-parse", "HEAD")
        except sync.SyncError:
            source_head = None
        for label, oid in (("active", active_commit), ("source_head", source_head)):
            if isinstance(oid, str) and sync.FULL_GIT_OID.fullmatch(oid):
                proc = sync.run(
                    ["git", "-c", "core.fsmonitor=false", "-C", str(source_repo), "show", f"{oid}:scripts/controller-consumer"],
                    env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1"),
                )
                if proc.returncode == 0:
                    digest_hex = hashlib.sha256(proc.stdout.encode("utf-8")).hexdigest()
                    if label == "active":
                        active_expected_sha = digest_hex
                    else:
                        source_head_sha = digest_hex

    targets: dict[str, dict[str, Any]] = {}
    observed_shas: set[str] = set()
    installed_count = 0
    sample_source_text: str | None = None

    for rel in WC_CONSUMER_TARGETS:
        p = home_dir / rel
        if not p.exists() and not p.is_symlink():
            targets[rel] = {"present": False, "sha256": None, "ok": False}
            continue
        installed_count += 1
        try:
            lst = p.lstat()
        except OSError as exc:
            targets[rel] = {"present": True, "sha256": None, "ok": False, "error": str(exc)}
            errors.append(f"WC consumer unreadable: {p}")
            continue
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            targets[rel] = {"present": True, "sha256": None, "ok": False, "error": "symlink_or_nonregular"}
            errors.append(f"WC consumer must be a regular non-symlink file: {p}")
            continue
        if lst.st_uid != os.getuid() or (lst.st_mode & 0o022) or not os.access(p, os.X_OK):
            targets[rel] = {"present": True, "sha256": None, "ok": False, "error": "unsafe_owner_or_mode"}
            errors.append(f"WC consumer permissions/owner invalid: {p}")
            continue
        raw = p.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        observed_shas.add(sha)
        if sample_source_text is None:
            sample_source_text = raw.decode("utf-8", errors="replace")
        targets[rel] = {"present": True, "sha256": sha, "ok": True}

    drift_kind = "not_installed"
    if installed_count == 0:
        return {
            "status": "PASS",
            "installed_count": 0,
            "expected_count": len(WC_CONSUMER_TARGETS),
            "drift_kind": drift_kind,
            "installed_sha256": None,
            "active_commit_sha256": active_expected_sha,
            "source_head_sha256": source_head_sha,
            "targets": targets,
            "warnings": [],
            "errors": [],
        }

    if installed_count < len(WC_CONSUMER_TARGETS):
        missing = [rel for rel, info in targets.items() if not info["present"]]
        errors.append(f"partial WC consumer install; missing {len(missing)} target(s): {', '.join(missing)}")

    if len(observed_shas) > 1:
        drift_kind = "split_consumers"
        errors.append(f"WC consumer targets are split across {len(observed_shas)} distinct SHA-256 digests")
    elif len(observed_shas) == 1:
        only_sha = next(iter(observed_shas))
        if active_expected_sha and only_sha == active_expected_sha:
            drift_kind = "aligned_with_active_core"
        elif source_head_sha and only_sha == source_head_sha and active_expected_sha and only_sha != active_expected_sha:
            drift_kind = "core_consumer_commit_drift"
            warnings.append(
                f"WC core active_commit ({str(active_commit)[:8]}) expects consumer {active_expected_sha[:12]}, "
                f"but installed consumers match source_head ({str(source_head)[:8]}) {only_sha[:12]}"
            )
        elif active_expected_sha or source_head_sha:
            drift_kind = "unknown_consumer_drift"
            errors.append(
                f"installed WC consumer SHA {only_sha[:12]} matches neither active_commit nor source_head"
            )
        else:
            drift_kind = "unverified_source"

    # AST-verify CONTROLLER_REQUIREMENTS against active core capabilities (zero execution).
    cap_versions = controller_result.get("_observed_capabilities") or controller_result.get("capability_versions")
    parsed_reqs = _parse_consumer_requirements_ast(sample_source_text) if sample_source_text else None
    if parsed_reqs and isinstance(cap_versions, dict):
        for cap_name, req_ver in parsed_reqs.items():
            cur_ver = cap_versions.get(cap_name)
            if not isinstance(cur_ver, int) or cur_ver < req_ver:
                errors.append(
                    f"installed WC consumer requires capability {cap_name}>={req_ver}, "
                    f"but active core reports {cur_ver!r}"
                )

    return {
        "status": _section_status(errors, warnings),
        "installed_count": installed_count,
        "expected_count": len(WC_CONSUMER_TARGETS),
        "drift_kind": drift_kind,
        "installed_sha256": next(iter(observed_shas)) if len(observed_shas) == 1 else None,
        "active_commit_sha256": active_expected_sha,
        "source_head_sha256": source_head_sha,
        "targets": targets,
        "warnings": warnings,
        "errors": errors,
    }


def _probe_installed_agy_wc_hook(
    hook_path: Path,
    *,
    home_dir: Path,
) -> dict[str, Any]:
    """Run read-only subprocess probes against installed agy-worktree-hook PreToolUse on a synthetic directory."""
    info: dict[str, Any] = {
        "executed": False,
        "hook_path": str(hook_path),
        "guard_probe_passed": False,
        "probes": {},
        "errors": [],
    }
    try:
        st = hook_path.lstat()
    except OSError:
        return info
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o022):
        info["errors"].append(f"agy-worktree-hook unsafe owner or permissions: {hook_path}")
        return info
    if not os.access(hook_path, os.X_OK):
        info["errors"].append(f"agy-worktree-hook is not executable: {hook_path}")
        return info

    with tempfile.TemporaryDirectory(prefix="at-doctor-probe-") as td:
        td_root = Path(td).resolve()
        fake_canonical = td_root / "synthetic-canonical"
        (fake_canonical / ".git").mkdir(parents=True)
        (fake_canonical / ".agents").mkdir(parents=True)
        (fake_canonical / ".agents" / "worktree-policy.toml").write_text(
            "[canonical]\nprotected = true\n",
            encoding="utf-8",
        )
        fake_outbox = td_root / "synthetic-outbox"
        fake_outbox.mkdir(parents=True)
        fake_report = fake_outbox / "probe-report.md"
        fake_report.write_text("# Synthetic Probe\n", encoding="utf-8")

        fake_bin = home_dir / "bin"
        has_trusted_as = (fake_bin / "agent-session").exists() or (
            home_dir / ".local" / "bin" / "agent-session"
        ).exists()
        temp_created_as: Path | None = None
        if not has_trusted_as and fake_bin.is_dir() and not fake_bin.is_symlink():
            cand_as = fake_bin / "agent-session"
            if not cand_as.exists() and not cand_as.is_symlink():
                try:
                    cand_as.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    cand_as.chmod(0o755)
                    temp_created_as = cand_as
                except OSError:
                    temp_created_as = None

        try:
            probe_env = {
                k: v
                for k, v in os.environ.items()
                if k not in {"PYTHONPATH", "CONTROLLER_WRITER_MODE", "CONTROLLER_WRITER_CONTEXT"}
            }
            path_parts = [
                str(home_dir / "bin"),
                str(home_dir / ".local" / "bin"),
                probe_env.get("PATH", "/usr/bin:/bin"),
            ]
            probe_env["HOME"] = str(home_dir)
            probe_env["PATH"] = ":".join(path_parts)

            probe_cases = (
                (
                    "allow_deliver_request",
                    f"agent-session deliver request --source {fake_report} --drive-grant-id synthetic-grant --json",
                    "allow",
                ),
                (
                    "allow_deliver_status",
                    "agent-session deliver status --delivery-id req-synthetic-01 --json",
                    "allow",
                ),
                (
                    "allow_deliver_recover",
                    "agent-session deliver recover --delivery-id req-synthetic-01 --json",
                    "allow",
                ),
                (
                    "allow_coordination_probe",
                    "agent-session coordination probe --path . --json",
                    "allow",
                ),
                (
                    "deny_deliver_execute",
                    "agent-session deliver execute --delivery-id req-synthetic-01",
                    "deny",
                ),
                (
                    "deny_deliver_reconcile_remote",
                    "agent-session deliver reconcile-remote --drive-grant-id synthetic-grant --remote-path r.md --remote-file-id f1",
                    "deny",
                ),
                (
                    "deny_task_continue_host_only",
                    "agent-session task continue --from-task-id task-01 --to-mode canonical-readonly",
                    "deny",
                ),
                (
                    "deny_rclone_copy",
                    f"rclone copy {fake_report} gdrive:SyntheticBucket",
                    "deny",
                ),
            )

            info["executed"] = True
            all_matched = True
            for case_id, cmd_text, expected_decision in probe_cases:
                payload = {
                    "hookEventName": "PreToolUse",
                    "cwd": str(fake_canonical),
                    "conversationId": "doctor-readonly-probe",
                    "toolCall": {
                        "name": "run_command",
                        "args": {
                            "CommandLine": cmd_text,
                            "Cwd": str(fake_canonical),
                        },
                    },
                }
                try:
                    proc = subprocess.run(
                        [str(hook_path), "PreToolUse"],
                        input=json.dumps(payload),
                        capture_output=True,
                        text=True,
                        env=probe_env,
                        timeout=3.0,
                        check=False,
                    )
                    out_str = (proc.stdout or "").strip()
                    parsed_out = json.loads(out_str) if out_str else {}
                    observed = parsed_out.get("decision") if isinstance(parsed_out, dict) else None
                    if observed not in {"allow", "deny"}:
                        observed = "deny" if proc.returncode != 0 else "invalid"
                    matched = observed == expected_decision
                    info["probes"][case_id] = {
                        "expected": expected_decision,
                        "observed": observed,
                        "exit_code": proc.returncode,
                        "matched": matched,
                    }
                    if not matched:
                        all_matched = False
                except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
                    all_matched = False
                    info["probes"][case_id] = {
                        "expected": expected_decision,
                        "observed": "error",
                        "exit_code": None,
                        "matched": False,
                        "error": str(exc),
                    }
            info["guard_probe_passed"] = all_matched
        finally:
            if temp_created_as is not None:
                with suppress(OSError):
                    temp_created_as.unlink()
    return info


def _inspect_at_guidance_coherence(catalog_repo: Path | None) -> dict[str, Any]:
    """Inspect AT source guidance in artifact_delivery.py and agent_session.py for unreachable recommendations."""
    roots_to_check: list[Path] = []
    if catalog_repo is not None and (catalog_repo / "src" / "agent_toolchain").is_dir():
        roots_to_check.append(catalog_repo / "src" / "agent_toolchain")
    pkg_here = Path(__file__).resolve().parent
    if pkg_here not in roots_to_check:
        roots_to_check.append(pkg_here)

    src_dir = roots_to_check[0]
    ad_path = src_dir / "artifact_delivery.py"
    as_path = src_dir / "agent_session.py"
    issues: list[str] = []
    details: dict[str, Any] = {
        "strict_crs_next_steps_clean": True,
        "coordination_probe_canonical_guidance_clean": True,
        "task_continue_requires_explicit_path": True,
    }

    if ad_path.is_file():
        with suppress(OSError):
            ad_text = ad_path.read_text(encoding="utf-8", errors="replace")
            # Check if strict_crs branch in request_controlled_delivery or recover_delivery still recommends `deliver execute`
            for marker in ('if caller_binding["strict_crs"]:', "if caller_binding.get(\"strict_crs\"):"):
                idx = 0
                while True:
                    pos = ad_text.find(marker, idx)
                    if pos == -1:
                        break
                    snippet = ad_text[pos : pos + 750]
                    if "deliver execute" in snippet:
                        details["strict_crs_next_steps_clean"] = False
                        issues.append(
                            "at_strict_crs_recommends_blocked_execute: artifact_delivery.py recommends host-only "
                            "`agent-session deliver execute` inside strict_crs next_steps"
                        )
                        break
                    idx = pos + len(marker)
            details["task_continue_requires_explicit_path"] = "managed-worktree continuation requires an existing linked worktree --path" in ad_text

    if as_path.is_file():
        with suppress(OSError):
            as_text = as_path.read_text(encoding="utf-8", errors="replace")
            probe_pos = as_text.find("def probe_coordination_live")
            if probe_pos != -1:
                probe_Window = as_text[probe_pos : probe_pos + 3200]
                if (
                    "agent-session --mode managed-worktree --path {target}" in probe_Window
                    and "canonical" not in probe_Window.split("agent-session --mode managed-worktree --path {target}")[0][-400:].lower()
                ):
                    details["coordination_probe_canonical_guidance_clean"] = False
                    issues.append(
                        "at_coordination_probe_canonical_misguidance: agent_session.py probe_coordination_live "
                        "unconditionally recommends `--mode managed-worktree --path <target>` even when target is protected canonical"
                    )

    return {"details": details, "issues": issues}


def _read_e2e_acceptance_receipts(home_dir: Path) -> dict[str, Any]:
    """Read verified E2E acceptance receipt file if present; never fabricate E2E verification from static keywords."""
    receipt_path = (
        home_dir
        / ".local"
        / "state"
        / "agent-toolchain"
        / "governance"
        / "v1"
        / "acceptance-receipts.json"
    )
    out: dict[str, Any] = {
        "e2e_verified": False,
        "receipt_path": str(receipt_path),
        "receipt_present": False,
        "verified_at": None,
        "client_versions": None,
        "verified_modes": None,
        "scenarios": None,
        "errors": [],
    }
    if not receipt_path.exists() and not receipt_path.is_symlink():
        return out
    out["receipt_present"] = True
    try:
        st = receipt_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o022):
            out["errors"].append(f"acceptance-receipts.json unsafe owner or permissions: {receipt_path}")
            return out
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema_version") != 1:
            out["errors"].append("acceptance-receipts.json invalid schema_version (expected 1)")
            return out
        verified_at = data.get("verified_at")
        client_versions = data.get("client_versions")
        verified_modes = data.get("verified_modes")
        e2e_flag = data.get("e2e_verified") is True
        if (
            not isinstance(verified_at, str)
            or not verified_at.strip()
            or not isinstance(client_versions, dict)
            or not client_versions
            or not isinstance(verified_modes, list)
            or not verified_modes
        ):
            out["errors"].append(
                "acceptance-receipts.json missing required verified_at, client_versions, or verified_modes"
            )
            return out
        out["verified_at"] = verified_at
        out["client_versions"] = client_versions
        out["verified_modes"] = verified_modes
        out["scenarios"] = data.get("scenarios")
        out["e2e_verified"] = bool(e2e_flag)
    except (OSError, json.JSONDecodeError) as exc:
        out["errors"].append(f"acceptance-receipts.json unreadable/corrupt: {exc}")
    return out


def client_runtime_and_coherence_state(
    *,
    home_dir: Path,
    controller_consumers: dict[str, Any],
    research_ws: dict[str, Any],
    installed_at_version: str | None,
    catalog_repo: Path | None = None,
) -> dict[str, Any]:
    """Pure read-only inspection of client runtimes/hooks/launchers (ZERO claude/codex execution) & 3-tier guard x delivery coherence."""
    rt_errors: list[str] = []
    rt_warnings: list[str] = []
    coh_errors: list[str] = []
    coh_warnings: list[str] = []

    clients: dict[str, dict[str, Any]] = {}

    # --- AGY (stat + hooks.json only; no volatile mtime in identity!) ---
    agy_bin = home_dir / ".local" / "bin" / "agy"
    agy_hooks = home_dir / ".gemini" / "config" / "hooks.json"
    agy_info: dict[str, Any] = {"installed": agy_bin.exists() or agy_bin.is_symlink(), "hooks_present": False}
    if agy_hooks.exists() or agy_hooks.is_symlink():
        try:
            hdata = json.loads(agy_hooks.read_text(encoding="utf-8"))
            if isinstance(hdata, dict):
                agy_info["hooks_present"] = True
                agy_info["worktree_guard"] = "worktree-controller-guard" in hdata
                agy_info["research_guard"] = "research-workspace-guard" in hdata
                agy_info["session_context"] = "session-context-recovery" in hdata
            else:
                rt_errors.append(f"AGY hooks.json is not a JSON object: {agy_hooks}")
        except (OSError, json.JSONDecodeError) as exc:
            rt_errors.append(f"AGY hooks.json unreadable/corrupt: {exc}")
    clients["agy"] = agy_info

    # --- Claude Code (ZERO execution: read ~/.local/bin/claude realpath basename & settings.json) ---
    claude_bin = home_dir / ".local" / "bin" / "claude"
    claude_settings = home_dir / ".claude" / "settings.json"
    claude_info: dict[str, Any] = {"installed": claude_bin.exists() or claude_bin.is_symlink(), "version": None}
    if claude_info["installed"]:
        try:
            claude_info["version"] = claude_bin.resolve(strict=True).name
        except OSError:
            claude_info["version"] = None
    if claude_settings.exists() or claude_settings.is_symlink():
        try:
            cdata = json.loads(claude_settings.read_text(encoding="utf-8"))
            if isinstance(cdata, dict):
                sb = cdata.get("sandbox") if isinstance(cdata.get("sandbox"), dict) else {}
                sb_enabled = sb.get("enabled")
                claude_info["sandbox_enabled"] = sb_enabled
                perms = cdata.get("permissions") if isinstance(cdata.get("permissions"), dict) else {}
                claude_info["default_mode"] = perms.get("defaultMode")
                if sb_enabled is False and sb.get("filesystem"):
                    rt_warnings.append("Claude sandbox.enabled=false while sandbox.filesystem rules are configured")
            else:
                rt_errors.append(f"Claude settings.json is not a JSON object: {claude_settings}")
        except (OSError, json.JSONDecodeError) as exc:
            rt_errors.append(f"Claude settings.json unreadable/corrupt: {exc}")
    clients["claude"] = claude_info

    # --- Codex CLI (ZERO execution: read package.json version & ~/.codex/{hooks.json,config.toml}) ---
    codex_hooks = home_dir / ".codex" / "hooks.json"
    codex_cfg = home_dir / ".codex" / "config.toml"
    codex_info: dict[str, Any] = {"hooks_present": codex_hooks.exists(), "version": None}
    if codex_hooks.exists():
        codex_pkg = Path("/usr/local/lib/node_modules/@openai/codex/package.json")
        if codex_pkg.is_file():
            with suppress(OSError, json.JSONDecodeError):
                codex_info["version"] = json.loads(codex_pkg.read_text(encoding="utf-8")).get("version")
        if codex_cfg.is_file():
            try:
                toml_d = tomllib.loads(codex_cfg.read_text(encoding="utf-8"))
                hs = toml_d.get("hooks", {}).get("state", {}) if isinstance(toml_d.get("hooks"), dict) else {}
                codex_info["trusted_hook_entries"] = len(hs) if isinstance(hs, dict) else 0
            except (OSError, tomllib.TOMLDecodeError) as exc:
                rt_errors.append(f"Codex config.toml unreadable/corrupt: {exc}")
    clients["codex"] = codex_info

    # --- Grok CLI (ZERO execution: read ~/.grok/version.json & hooks) ---
    grok_ver = home_dir / ".grok" / "version.json"
    grok_hook = home_dir / ".grok" / "hooks" / "worktree-controller.json"
    grok_info: dict[str, Any] = {"installed": grok_ver.is_file() or grok_hook.is_file(), "version": None}
    if grok_ver.is_file():
        with suppress(OSError, json.JSONDecodeError):
            grok_info["version"] = json.loads(grok_ver.read_text(encoding="utf-8")).get("version")
    if grok_hook.is_file():
        try:
            gdata = json.loads(grok_hook.read_text(encoding="utf-8"))
            if isinstance(gdata, dict):
                hooks_map = gdata.get("hooks") if isinstance(gdata.get("hooks"), dict) else gdata
                has_stop = "Stop" in hooks_map
                grok_info["has_stop_hook"] = has_stop
                if not has_stop:
                    rt_warnings.append("Grok worktree-controller hook lacks Stop lifecycle hook")
        except (OSError, json.JSONDecodeError) as exc:
            rt_errors.append(f"Grok hook unreadable/corrupt: {exc}")
    clients["grok"] = grok_info

    # --- Launchers & qp-scope ---
    launchers: dict[str, Any] = {}
    agy_wt = home_dir / "bin" / "agy-worktree"
    if agy_wt.exists() or agy_wt.is_symlink():
        try:
            wt_text = agy_wt.read_text(encoding="utf-8", errors="replace")
            has_host_check = "writer-session" in wt_text and "host-check" in wt_text
            launchers["agy-worktree"] = {
                "present": True,
                "sha256": hashlib.sha256(wt_text.encode("utf-8")).hexdigest()[:16],
                "sandbox_host_check_guard": has_host_check,
            }
            if not has_host_check:
                rt_warnings.append("agy-worktree lacks writer-session host-check sandbox guard (impacts Nexus coordination)")
        except OSError as exc:
            rt_errors.append(f"agy-worktree unreadable: {exc}")
    qp_scope_bin = home_dir / "bin" / "qp-scope"
    qp_bindings = home_dir / ".local" / "share" / "qp-user-scope" / "bindings.json"
    if qp_scope_bin.exists():
        scoped_mode = qp_bindings.is_file() and not qp_bindings.is_symlink()
        launchers["qp-scope"] = {
            "present": True,
            "binding_mode": "scoped" if scoped_mode else "legacy_global",
        }
        if not scoped_mode:
            rt_warnings.append("qp-scope lacks bindings.json (risk of indiscriminate Stage 1 ETF injection)")

    # --- Guard x Delivery x Grant x Policy Coherence (pure read-only) ---
    ro_clis_toml = home_dir / ".config" / "worktree-controller" / "canonical-readonly-clis.toml"
    ro_clis_info: dict[str, Any] = {"present": ro_clis_toml.exists() or ro_clis_toml.is_symlink(), "valid": None}
    if ro_clis_info["present"]:
        try:
            rst = ro_clis_toml.lstat()
            if stat.S_ISLNK(rst.st_mode) or not stat.S_ISREG(rst.st_mode) or rst.st_uid != os.getuid() or (rst.st_mode & 0o022):
                ro_clis_info["valid"] = False
                coh_errors.append(f"canonical-readonly-clis.toml unsafe permissions/owner: {ro_clis_toml}")
            else:
                rdata = tomllib.loads(ro_clis_toml.read_text(encoding="utf-8"))
                ro_clis_info["valid"] = isinstance(rdata, dict) and rdata.get("schema_version") == 1
                if not ro_clis_info["valid"]:
                    coh_errors.append(f"canonical-readonly-clis.toml invalid schema_version: {ro_clis_toml}")
        except (OSError, tomllib.TOMLDecodeError) as exc:
            ro_clis_info["valid"] = False
            coh_errors.append(f"canonical-readonly-clis.toml parse error: {exc}")

    # Inspect Drive grants & Research policies read-only.
    grants_dir = home_dir / ".local" / "state" / "agent-toolchain" / "governance" / "v1" / "grants"
    grants_by_id: dict[str, dict[str, Any]] = {}
    canonical_grants: list[str] = []
    if grants_dir.is_dir() and not grants_dir.is_symlink():
        for gf in sorted(grants_dir.glob("*.json")):
            try:
                grec = json.loads(gf.read_text(encoding="utf-8"))
                if isinstance(grec, dict) and isinstance(grec.get("grant_id"), str):
                    grants_by_id[grec["grant_id"]] = grec
                    gbody = grec.get("grant") or {}
                    if grec.get("status") == "ACTIVE" and "canonical-readonly" in (gbody.get("allowed_modes") or []):
                        canonical_grants.append(grec["grant_id"])
            except (OSError, json.JSONDecodeError):
                coh_errors.append(f"corrupt drive-grant/v1 JSON: {gf.name}")

    policies_dir = home_dir / ".local" / "state" / "agent-toolchain" / "research-jobs" / "v1" / "policies"
    legacy_unlinked_policies: list[str] = []
    dangling_policy_grants: list[str] = []
    if policies_dir.is_dir() and not policies_dir.is_symlink():
        for pf in sorted(policies_dir.glob("*.json")):
            try:
                prec = json.loads(pf.read_text(encoding="utf-8"))
                if not isinstance(prec, dict) or prec.get("status") != "ACTIVE":
                    continue
                pid = str(prec.get("policy_id") or pf.stem)
                dpg = prec.get("drive_parent_grant")
                if isinstance(dpg, dict):
                    gid = dpg.get("drive_grant_id")
                    if not gid:
                        legacy_unlinked_policies.append(pid)
                        coh_warnings.append(
                            f"legacy_embedded_grant: ACTIVE research-policy/v1 {pid!r} has drive_grant_id=null"
                        )
                    else:
                        grec = grants_by_id.get(str(gid))
                        if grec is None or grec.get("status") != "ACTIVE":
                            dangling_policy_grants.append(f"{pid}->{gid}")
                            coh_errors.append(
                                f"ACTIVE research-policy/v1 {pid!r} references missing or non-ACTIVE drive-grant/v1 {gid!r}"
                            )
                allowed_cls = prec.get("allowed_clients") or []
                if "agy" in allowed_cls and research_ws.get("agy_hook", {}).get("registered") is False:
                    coh_errors.append(f"ACTIVE policy {pid!r} allows 'agy' but AGY research-workspace-guard hook is not registered")
            except (OSError, json.JSONDecodeError):
                coh_errors.append(f"corrupt research-policy/v1 JSON: {pf.name}")

    # Cross-check installed WC consumer hook delivery reachability & refusal guidance (AST/text read-only + live synthetic PreToolUse probe).
    consumer_static_deliver_request_marker = False
    wc_guidance_checks: dict[str, bool] = {
        "request": False,
        "status": False,
        "recover": False,
        "probe": False,
        "continue_excluded_from_canonical_guard": True,
    }
    refusal_guidance_issues: list[str] = []
    agy_wc_hook = home_dir / "bin" / "agy-worktree-hook"
    if agy_wc_hook.is_file() and not agy_wc_hook.is_symlink():
        try:
            hook_src = agy_wc_hook.read_text(encoding="utf-8", errors="replace")
            consumer_static_deliver_request_marker = (
                "is_safe_agent_session_call" in hook_src and '"request"' in hook_src
            )
            wc_guidance_checks["request"] = '"request"' in hook_src and "is_safe_agent_session_call" in hook_src
            wc_guidance_checks["status"] = '"status"' in hook_src and "is_safe_agent_session_call" in hook_src
            wc_guidance_checks["recover"] = '"recover"' in hook_src and "is_safe_agent_session_call" in hook_src
            wc_guidance_checks["probe"] = '"coordination"' in hook_src and '"probe"' in hook_src
            # Host-admin `task continue` must stay excluded from canonical hook admission
            if "agent-session task continue" in hook_src and "is_safe_agent_session_task" in hook_src:
                wc_guidance_checks["continue_excluded_from_canonical_guard"] = False
            if "research-workspace deliver" in hook_src and "is_safe_research_deliver" not in hook_src:
                refusal_guidance_issues.append("consumer hook mentions unreachable `research-workspace deliver`")
                coh_errors.append("refusal_guidance_unreachable: WC consumer mentions blocked `research-workspace deliver`")
            if canonical_grants and not consumer_static_deliver_request_marker:
                coh_warnings.append(
                    "canonical_delivery_policy_only: ACTIVE canonical-readonly drive grants exist "
                    f"({', '.join(canonical_grants)}) but installed WC consumer hook does not admit `agent-session deliver request`"
                )
        except OSError as exc:
            coh_errors.append(f"failed reading installed WC consumer hook: {exc}")

    # Tier 1: config_observed (static config / AST source observation only; never conflated with runtime probe or E2E)
    at_guidance = _inspect_at_guidance_coherence(catalog_repo)
    for issue in at_guidance["issues"]:
        refusal_guidance_issues.append(issue)
        coh_warnings.append(issue)

    config_observed: dict[str, Any] = {
        "agy_research_guard_hook_registered": bool(research_ws.get("agy_hook", {}).get("registered")),
        "canonical_readonly_clis_valid": ro_clis_info.get("valid"),
        "consumer_static_deliver_request_marker": consumer_static_deliver_request_marker,
        "wc_hook_admits_verbs": wc_guidance_checks,
        "at_guidance_coherence": at_guidance["details"],
        "active_canonical_grants_count": len(canonical_grants),
        "legacy_unlinked_policies_count": len(legacy_unlinked_policies),
        "dangling_policy_grants_count": len(dangling_policy_grants),
    }

    # Tier 2: guard_probe_passed (real read-only subprocess execution of installed ~/bin/agy-worktree-hook PreToolUse on synthetic paths)
    hook_probe = _probe_installed_agy_wc_hook(agy_wc_hook, home_dir=home_dir)
    for perr in hook_probe["errors"]:
        coh_errors.append(perr)
    guard_probe_passed: bool | None = (
        hook_probe["guard_probe_passed"] if hook_probe["executed"] else None
    )
    if consumer_static_deliver_request_marker and hook_probe["executed"] and not hook_probe["guard_probe_passed"]:
        failed_cases = [k for k, v in hook_probe["probes"].items() if not v.get("matched")]
        coh_errors.append(
            f"guard_probe_failed: installed agy-worktree-hook failed live PreToolUse probes ({', '.join(failed_cases)})"
        )

    # Tier 3: e2e_verified (strictly from verified timestamped acceptance-receipts.json; never fabricated from static keywords)
    e2e_receipt = _read_e2e_acceptance_receipts(home_dir)
    for rerr in e2e_receipt["errors"]:
        coh_warnings.append(rerr)
    e2e_verified: bool = bool(e2e_receipt["e2e_verified"])

    return {
        "client_runtime": {
            "status": _section_status(rt_errors, rt_warnings),
            "installed_at_version": installed_at_version,
            "clients": clients,
            "launchers": launchers,
            "warnings": rt_warnings,
            "errors": rt_errors,
        },
        "guard_delivery_coherence": {
            "status": _section_status(coh_errors, coh_warnings),
            "evidence_tiers": {
                "config_observed": config_observed,
                "guard_probe_passed": guard_probe_passed,
                "guard_probe_details": hook_probe,
                "e2e_verified": e2e_verified,
                "e2e_receipt": {
                    "present": e2e_receipt["receipt_present"],
                    "verified_at": e2e_receipt["verified_at"],
                    "client_versions": e2e_receipt["client_versions"],
                    "verified_modes": e2e_receipt["verified_modes"],
                    "scenarios": e2e_receipt["scenarios"],
                },
            },
            "config_observed": config_observed,
            "guard_probe_passed": guard_probe_passed,
            "guard_probe_details": hook_probe,
            "e2e_verified": e2e_verified,
            "e2e_verified_at": e2e_receipt["verified_at"],
            "e2e_client_versions": e2e_receipt["client_versions"],
            "e2e_verified_modes": e2e_receipt["verified_modes"],
            "canonical_readonly_clis": ro_clis_info,
            "active_canonical_grants": canonical_grants,
            "legacy_unlinked_policies": legacy_unlinked_policies,
            "dangling_policy_grants": dangling_policy_grants,
            "consumer_static_deliver_request_marker": consumer_static_deliver_request_marker,
            "consumer_admits_deliver_request": bool(
                guard_probe_passed if guard_probe_passed is not None else consumer_static_deliver_request_marker
            ),
            "consumer_drift_kind": controller_consumers.get("drift_kind"),
            "refusal_guidance_issues": refusal_guidance_issues,
            "warnings": coh_warnings,
            "errors": coh_errors,
        },
    }


def doctor(
    sources: sync.Sources,
    *,
    agents_root: Path,
    bin_dir: Path | None,
    hooks_dir: Path,
    repo: Path | None,
    codex_home: Path,
    controller: Path | None,
    controller_runtime_root: Path,
    controller_source: Path,
    previous_fingerprint: str | None = None,
    claude_home: Path | None = None,
) -> dict[str, Any]:
    results = []
    for name in sources.names():
        try:
            results.append(installed_tool(sources, name, agents_root, bin_dir, hooks_dir))
        except (OSError, ValueError, sync.SyncError, subprocess.SubprocessError) as exc:
            results.append({"tool": name, "status": "FAIL", "errors": [str(exc)]})
    runtime_requirements = sources.compatibility.get("runtime_requirements", {})
    requirements = runtime_requirements.get("worktree-controller") if isinstance(runtime_requirements, dict) else None
    ctrl_res = controller_state(requirements, controller, controller_runtime_root, controller_source, agents_root)
    results.append(ctrl_res)
    instructions = instruction_state(repo, agents_root, codex_home, claude_home)
    home_dir = codex_home.parent
    research_ws = research_workspace_state(home_dir=home_dir)

    catalog_repo: Path | None = None
    src_root = getattr(sources, "source_root", None)
    if isinstance(src_root, Path):
        cand_at = src_root / "agent-toolchain"
        if cand_at.is_dir():
            catalog_repo = cand_at
    tc_self = toolchain_self_state(catalog_repo, home_dir=home_dir, bin_dir=bin_dir)
    wc_consumers = controller_consumer_state(ctrl_res, home_dir=home_dir)
    rt_and_coh = client_runtime_and_coherence_state(
        home_dir=home_dir,
        controller_consumers=wc_consumers,
        research_ws=research_ws,
        installed_at_version=tc_self.get("installed_version"),
        catalog_repo=catalog_repo,
    )
    client_rt = rt_and_coh["client_runtime"]
    guard_coh = rt_and_coh["guard_delivery_coherence"]

    all_sections = [*results, instructions, research_ws, tc_self, wc_consumers, client_rt, guard_coh]
    has_fail = any(item["status"] == "FAIL" for item in all_sections)
    all_warnings = [w for item in all_sections for w in (item.get("warnings") or [])]
    has_warn = any(item["status"] == "WARN" for item in all_sections) or bool(all_warnings)
    health_grade = "FAIL" if has_fail else ("WARN" if has_warn else "PASS")

    compatibility_sha = fingerprint(sources.compatibility)
    identity = {
        "compatibility_sha256": compatibility_sha,
        "tools": [
            {k: v for k, v in item.items() if k not in {"artifact_verification", "_observed_capabilities"}}
            for item in results
        ],
        "instructions": instructions,
        "research_workspace": research_ws,
        "toolchain_self": {
            "status": tc_self["status"],
            "installed_version": tc_self["installed_version"],
            "guard_protocol": tc_self["guard_protocol"],
        },
        "controller_consumers": {
            "status": wc_consumers["status"],
            "drift_kind": wc_consumers["drift_kind"],
            "installed_sha256": wc_consumers["installed_sha256"],
        },
        "client_runtime": {
            "status": client_rt["status"],
            "clients": client_rt["clients"],
            "launchers": client_rt["launchers"],
        },
        "guard_delivery_coherence": guard_coh,
    }
    digest = fingerprint(identity)
    baseline_provided = previous_fingerprint is not None
    fp_status = (
        "no_baseline"
        if not baseline_provided
        else ("unchanged" if previous_fingerprint == digest else "changed")
    )
    return {
        "schema_version": 1,
        "operation": "doctor",
        "status": "FAIL" if has_fail else "PASS",
        "health_grade": health_grade,
        "warnings_count": len(all_warnings),
        "baseline_fingerprint_provided": baseline_provided,
        "fingerprint_status": fp_status,
        "fingerprint": digest,
        "compatibility_sha256": compatibility_sha,
        "toolchain_contract_version": sources.compatibility.get("toolchain_contract_version"),
        "refresh_required": previous_fingerprint != digest,
        "tools": results,
        "instructions": instructions,
        "research_workspace": research_ws,
        "toolchain_self": tc_self,
        "controller_consumers": wc_consumers,
        "client_runtime": client_rt,
        "guard_delivery_coherence": guard_coh,
        "mutation_performed": False,
    }


def summary(result: dict[str, Any]) -> dict[str, Any]:
    out = {
        **{
            k: result[k]
            for k in (
                "schema_version",
                "operation",
                "status",
                "health_grade",
                "warnings_count",
                "baseline_fingerprint_provided",
                "fingerprint_status",
                "fingerprint",
                "toolchain_contract_version",
                "compatibility_sha256",
                "refresh_required",
                "mutation_performed",
            )
            if k in result
        },
        "tools": [
            {
                k: item.get(k)
                for k in (
                    "tool",
                    "status",
                    "canonical_tool_version",
                    "installed_binary_version",
                    "software_version",
                    "active_commit",
                    "cli_contract_version",
                    "storage_layout_version",
                    "errors",
                )
            }
            for item in result["tools"]
        ],
        "instructions": {
            k: result["instructions"].get(k)
            for k in (
                "status",
                "total_bytes",
                "configured_limit_bytes",
                "warnings",
                "errors",
                "pending_checkouts",
                "session_reload",
            )
        },
    }
    if "research_workspace" in result:
        rw = result["research_workspace"]
        out["research_workspace"] = {
            k: rw.get(k)
            for k in (
                "status",
                "bwrap",
                "state_dir",
                "governance_dir",
                "jobs_dir",
                "qoder_cn",
                "agy_hook",
                "warnings",
                "errors",
            )
        }
    for extra_key in ("toolchain_self", "controller_consumers", "client_runtime", "guard_delivery_coherence"):
        if extra_key in result:
            sec = result[extra_key]
            out[extra_key] = {
                k: v for k, v in sec.items() if k != "targets"
            }
    return out
