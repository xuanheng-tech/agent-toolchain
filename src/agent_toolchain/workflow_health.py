"""Read-only deployed workflow and instruction diagnostics; never activates a tool."""

from __future__ import annotations

from collections.abc import Sequence
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tomllib
from typing import Any

# INTEGRATION-ADAPTER: workflow-deployment-health (single site; read-only installed runtime probes)
from . import research_guard as _research_guard
from . import tool_skill_sync as sync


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
    results.append(controller_state(requirements, controller, controller_runtime_root, controller_source, agents_root))
    instructions = instruction_state(repo, agents_root, codex_home, claude_home)
    research_ws = research_workspace_state(home_dir=codex_home.parent)
    compatibility_sha = fingerprint(sources.compatibility)
    identity = {
        "compatibility_sha256": compatibility_sha,
        "tools": [{k: v for k, v in item.items() if k not in {"artifact_verification"}} for item in results],
        "instructions": instructions,
        "research_workspace": research_ws,
    }
    digest = fingerprint(identity)
    return {
        "schema_version": 1,
        "operation": "doctor",
        "status": (
            "PASS"
            if all(item["status"] == "PASS" for item in [*results, instructions, research_ws])
            else "FAIL"
        ),
        "fingerprint": digest,
        "compatibility_sha256": compatibility_sha,
        "toolchain_contract_version": sources.compatibility.get("toolchain_contract_version"),
        "refresh_required": previous_fingerprint != digest,
        "tools": results,
        "instructions": instructions,
        "research_workspace": research_ws,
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
                "fingerprint",
                "toolchain_contract_version",
                "compatibility_sha256",
                "refresh_required",
                "mutation_performed",
            )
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
    return out
