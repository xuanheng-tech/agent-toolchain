# Changelog

All notable changes to `agent-toolchain` are documented in this file.

## Unreleased

## 1.2.1 - 2026-11-28

- Fixed: hardened `agent-session` `_launch_research_workspace()` with mandatory fail-closed preflight (`verify_agy_research_preflight`) checking AGY SemVer compatibility, `~/.gemini/config/hooks.json` `research-workspace-guard` registration/enabled state/broad matcher, deployed guard executable identity, live `guard-hook --protocol-check`, and absence of `.agents`/`.gemini`/`.git` customization directories before launching AGY.
- Fixed: closed silent research-session downgrade in `find_matching_ancestor_session()` by detecting Research Workspace `--settings` markers in kernel `/proc/<pid>/cmdline`; auth-failed research sessions now fail closed with `SESSION_AUTH_INVALID` instead of downgrading to normal-session `allow`.
- Fixed: enforced single active outer research session per workspace (`manifest.active_session` under existing workspace lock), `PR_SET_PDEATHSIG(SIGKILL)` + PGID wait-until-dead lifecycle on launcher abnormal exit, `recover` cleanup of dead `active_session`/stale settings files, post-archive `0500`/`0400` sealing of `work_dir`, and expanded `FORBIDDEN_AGY_RESEARCH_FLAGS` / `FORBIDDEN_AGY_SUBCOMMANDS` plus `statusLine.enabled=false` in `0400` `--settings`.
- Fixed: hardened `research_guard.py` with mid-session `hook_fingerprint` verification, parallel `active_execution`/`active_delivery` blocking on outer file/shell tools (closing parallel-tool symlink TOCTOU), canonical path `overwrite` on read/write/patch/shell paths, unexpected path-key refusal, `view_code_item` `File` key enforcement, and `.git` write prohibition.
- Changed: enhanced Research Workspace `public-data` egress bridge (`research_egress.py` & `research_egress_client.py`) while preserving fail-closed `--unshare-net` and DNS-pinned public IP boundaries: raised `MAX_RESPONSE_BYTES` from 16 MiB to 50 MiB (`MAX_FRAME_BYTES` to 72 MiB) with SHA-256 verification, added optional allowlist-validated `https://` `Referer` support, and added strictly bounded public-query `POST` (`application/x-www-form-urlencoded` / `application/json`, <= 8 KiB body, zero custom `Authorization`/`Cookie`/arbitrary headers, no POST redirects).
- Changed: extended `workflow_health.py` read-only `research_workspace_state` with `agy_hook` validation when `research-workspace-guard` is registered in `~/.gemini/config/hooks.json`.

## 1.2.0 - 2026-11-27

- Added: formal `research-workspace` CLI (`research-workspace/v1`, console script `research-workspace`, root wrapper `./research-workspace`) with fixed `Path.home()` storage roots (zero CLI/env bypass overrides), host-only `0600` HMAC authority (`grant_mac`, `manifest_mac`, hash-chained signed `audit.jsonl`), audited read-only input materialization (`--readonly-file`, `--readonly-git-export`, `--readonly-dir` sealed `0500`/`0400` with secret/symlink/hardlink/raw-Git-repo checks and pre-exec snapshot verification), lock-before-read-and-claim concurrency with monotonic `record_version` and live-process-safe crash recovery, fail-closed `/usr/bin/bwrap` sandboxing with PGID cleanup, DNS-pinned proxy-free lossless binary `AF_UNIX` `public-data` egress (`research_egress.py` + sandbox helper `research_egress_client.py`), and Drive folder-ID-bound delivery with overwrite refusal and remote Size + MD5 readback (`DRY_RUN` / `PARTIAL_FAILED` / `PARTIAL_INTERRUPTED` / `VERIFIED_DELIVERED`).
- Added: three-mode `agent-session` router (`canonical-readonly`, `managed-worktree`, `research-workspace`, console script `agent-session`, root wrapper `./agent-session`) with ephemeral Model-Only HTTP CONNECT proxy (`AGY_MODEL_API_HOSTS` -> `127.0.0.1:7894`), `0400` `--settings` isolation, synchronized `/proc`-lineage HMAC session binding, and authoritative AGY `PreToolUse` guard (`research_guard.py`, `research-workspace guard-hook` + `_session-exec`) with strict default-deny tool enforcement and zero non-research interference.
- Changed: pinned `manifests/snapshot-runner/tool_skill_manifest.json` to `snapshot-runner` `2.7.2` (`public_cli_contract_sha256` `42ffc904...`, `SR-PyOpt-A` pure-Python optimization + `/.` path-boundary fix, contract v5).
- Changed: extended `workflow_health.py` read-only `doctor` diagnostics with `research_workspace_state` checking `/usr/bin/bwrap` safety, `0700`/`0600` Research Workspace state permissions when present, and strict QoderCN 2-managed-link enforcement without failing healthy installations that have no workspaces yet.

## 1.1.0 - 2026-11-26

- Added: formal `wc-deliver` CLI (`src/agent_toolchain/wc_deliver.py`, console script entrypoint `wc-deliver`, executable repository-root wrapper `./wc-deliver`, `--version` bound to `coding-agent-toolchain`) orchestrating `worktree-controller`, `snapshot-runner`, and `git-finalize` with 4-stage closeout verification (`0/1/3/4/5`), fast-forward `--resume-publish`, strict mainline baseline alignment, default refusal of `bounded`/truncated snapshots with explicit `--reviewed-bounded-snapshot`, and opt-in `--register-reproducible-venv` pre-checked against Git status and Worktree Controller evidence gates.
- Changed: pinned `manifests/git-finalizer/tool_skill_manifest.json` to `git-finalizer` `2.0.2` (updated `public_cli_contract_sha256` `3937c410...` and `canonical_skill_sha256` `846e9fc9...`), retaining `snapshot-runner` `2.7.1` and `context-loader` `1.4.0` pins and full `RELEASED_CANONICAL_SKILL_SHA256` upgrade lineage.
- Changed: converged single-authority compatibility catalog and cross-tool manifest resolution in `tool_skill_sync.py` and aligned `workflow_health.py` per-client exposure checks with each client's native discovery contract (preserving minimal managed links for `qoder-cn`).

## 1.0.1 - 2026-11-22

- Changed: synced `toolchain_compatibility.json` (`snapshot_runner_contract_version` 5) and `manifests/{context-loader,snapshot-runner,git-finalizer}/tool_skill_manifest.json` with `snapshot-runner` `2.7.0` (contract 5), `git-finalizer` `2.0.1` (contract 10), and the updated `git-change-delivery` Skill payload digest (`9e4790e5...`).
- Added: recorded the `git-finalizer` `v2.0.1` canonical Skill payload digest in `RELEASED_CANONICAL_SKILL_SHA256` alongside `v2.0.0` lineage for seamless upgrades.

## 1.0.0 - 2026-11-20

- Added: standalone zero-dependency pure-Python `agent-toolchain` package (PyPI distribution `coding-agent-toolchain`, module `agent_toolchain`, `pyproject.toml` with `uv_build`, `requires-python = ">=3.12,<3.15"`, Apache-2.0) exposing `tool-skill-sync` and `tool-temp-dir` console scripts and thin executable root wrappers.
- Changed: extracted `errors`, `git_io`, `json_io`, `tool_skill_sync`, `tool_temp_dir`, and `workflow_health` under `src/agent_toolchain/`, cleanly decoupled from `git_finalizer.delivery` while preserving full CLI, bundle, and `toolchain_compatibility.json` v6 schema compatibility.
- Added: root `toolchain_compatibility.json` (`toolchain_contract_version` 6) and `manifests/{context-loader,snapshot-runner,git-finalizer}/tool_skill_manifest.json` aligned with `context-loader` `1.4.0` (contract 4), `snapshot-runner` `2.6.0` (contract 4), `git-finalizer` `2.0.0` (contract 10), and `worktree-controller` CLI `37..62` / storage `4..5`.
- Added: migrated unit/integration test suites (`tests/test_tool_skill_sync.py`, `tests/test_tool_temp_dir.py`, `tests/test_workflow_health.py`, `tests/test_package_contract.py`) and GitHub Actions CI, release, and OIDC PyPI publishing workflows.
