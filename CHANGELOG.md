# Changelog

All notable changes to `agent-toolchain` are documented in this file.

## Unreleased

## 1.4.19 - 2026-12-04

- Fix the Codex acceptance kernel-denial probe: mode-0400 sealed inputs fail the permission check (`EACCES`) before the read-only mount check (`EROFS`), so the probe never reached the live model turn. Accept either denial and prove the read-only mount with `statvfs`.

## 1.4.18 - 2026-12-04

- Codex Research Workspace uses the host ChatGPT login through a read-only single-file mount. Research processes can read the host tokens. Model CONNECT traffic is limited to `chatgpt.com:443`, and login refresh is reserved for the host.
- Replaced the Responses gateway and curl profile with a per-session Unix CONNECT socket. Each network profile needs a new host acceptance receipt covering a live model turn and verified artifact delivery.
- Record the reviewed external Worktree Controller 1.41.8 patch (governance marker no longer set by a bare `.git/worktree-controller` directory).

## 1.4.17 - 2026-12-04

- Fail closed with `CLI_INVALID_ARGS` when `AT_REMOTE_GIT_TIMEOUT` or `GF_REMOTE_GIT_TIMEOUT` is invalid or outside `(0, 300]` seconds instead of silently falling back to the default timeout.
- Fail closed in `_inspect_at_guidance_coherence` when source guidance modules are missing or unreadable instead of reporting clean booleans.
- Require POSIX `os.O_NOFOLLOW` and `os.O_CLOEXEC` directly across file-creation boundaries instead of silent `0` fallbacks, and simplify redundant exception/attribute wrappers in `canonical_sandbox` and `wc_deliver`.
- Update pinned catalog compatibility to `snapshot-runner` `2.7.3`, `git-finalizer` `2.1.3`, and reviewed external `worktree-controller` `1.41.7`.

## 1.4.16 - 2026-12-03

- Enable the workspace data socket for Codex public-data commands inside the isolated network namespace. The native probe and production client use the same read-only system configuration.
- Add a per-session Responses gateway for hosts with an authenticated HTTPS curl profile. The host retains the credentials. Keep support for dedicated inference sockets and require fresh host acceptance for the updated boundary.
- Record the reviewed external Worktree Controller 1.41.6 patch.

## 1.4.15 - 2026-12-03

- Record the reviewed external Worktree Controller 1.41.5 patch.

- Allow ordinary host agents to register and revoke signed research policies and run the fixed Codex research acceptance check. Guarded sessions, non-initial user namespaces and supervised agent-child services remain excluded.
- Keep the acceptance challenge bound to its existing Drive grant and verified host caller through adoption and delivery. Standalone adoption, delivery execution and job dispatch retain their existing caller requirements.

## 1.4.14 - 2026-12-03

- Route direct rclone data commands in guarded canonical-readonly sessions through the system client in bwrap. Mount its configuration read-write for refresh and share the host network for these commands. General computation stays offline.
- Allow host agents to register fetch read grants and install the fixed dispatcher units.
- Fix five Ruff SIM102 findings in the public release checks.

## 1.4.13 - 2026-12-03

- Report an unavailable source checkout observation in toolchain diagnostics. Preserve known project identity when Git cannot be read.
- Let temporary-directory identity errors propagate directly during cleanup.
- Record the reviewed external Worktree Controller 1.41.4 patch.

## 1.4.12 - 2026-12-03

- Update the catalog to Context Loader 1.4.1 and Git Finalizer 2.1.2. All three
  tool manifests now reference the delivery Skill shipped with Git Finalizer 2.1.2.

## 1.4.11 - 2026-12-03

- Bind the shared Git delivery Skill and companion manifests to Git Finalizer 2.1.1,
  whose integration receipt includes the Controller command to complete the publication lease.

## 1.4.10 - 2026-12-03

- Keep the same Drive fetch and delivery identity when a running provider's installed
  executable is replaced. Linux must confirm the original executable is unlinked.
  Process ID, boot ID and start time continue to distinguish sessions.

## 1.4.9 - 2026-12-03

- Run the Codex research client and all its tool processes inside the registered bwrap
  workspace, with a scoped inference socket, isolated client home and fail-closed research hook.
- Bind research launch to host acceptance of the installed Codex version. Acceptance now
  checks kernel denials, a separate live model turn, verified delivery and archival.
  Codex jobs use their signed policy and the confined session for each segment.

- `research-workspace job install-dispatcher` writes the installing terminal's proxy variables into the fetch and job/delivery service units. systemd user services do not inherit them, so Drive reads previously timed out without a hand-written drop-in.

## 1.4.8 - 2026-12-02

- Added `agent-session fetch request/status/list` for session-scoped, host-dispatched Drive reads. Read-only grants authorize a pinned folder subtree and optional exact files. The worker verifies parent IDs, enforces byte limits and publishes content hashes and Google Docs export metadata with the inbox path.
- Extended `research-workspace job install-dispatcher` with a fixed systemd user path/service pair for pending fetches. Existing delivery grants retain write-only access.

## 1.4.7 - 2026-12-02

- Added `agent-child start/wait/status/logs/stop` for long-running commands in transient Linux
  user services. Observers can reconnect, proxy variables travel by name, and ExecStopPost
  records the actual exit status. AT recognizes these units when applying host-only restrictions.
- Doctor uses the kernel UID map when reporting bwrap ownership. When host UID 0 is unmapped,
  the owner check reports `unverifiable_in_namespace` and requests a host-terminal check.
- Added `agent-session accept-codex-research --run-id ID --drive-grant-id GRANT`. A host terminal
  runs the native client with scripted Responses in a fresh offline workspace. It records native
  tool results and a verified Drive delivery for the generated fixture in the client receipt.
- Codex 0.172.0 can reject individual tool calls. A callback failure can permit execution.
  AT keeps production research pending and refuses the former Claude-style Codex launch plan.
  Host administrators can sign scoped Codex job policies. A pending job stops before staging
  inputs, creating a Drive folder or launching a worker.

## 1.4.6 - 2026-12-02

- Changed: the `guard_delivery_coherence` doctor probe now follows the Worktree Controller 1.39 floor semantics.
  - A plain `agent-session deliver request/status/recover` or `coordination probe` call must pass unchanged.
  - Other shell calls, including `rclone copy` and a shell write, must be rewritten to `writer-session floor-exec`.
  - An AGY `write_file` into the canonical checkout must be denied.
  - Any probe that does not match is `guard_probe_failed`.
- Removed: the doctor's `canonical-readonly-clis.toml` inspection and the consumer static-marker checks (`consumer_static_deliver_request_marker`, `wc_hook_admits_verbs`, the `canonical_delivery_policy_only` warning). The classifier they described is gone. Host-only verbs enforce their own boundary since 1.4.5.

## 1.4.5 - 2026-12-02

- Fixed (security): host-only verbs now enforce the host-terminal boundary themselves, instead of relying on the Worktree Controller hook's text classifier. These verbs are grant register/revoke, `task admit/handoff/continue`, `deliver submit/adopt/execute/dispatch/reconcile-remote`, and Research Job policy register/revoke, worker dispatch and unit installer. They return `UNTRUSTED_CALLER_CONTEXT` / `POLICY_ADMIN_FORBIDDEN` in either of two cases, both judged from kernel facts:
  - the caller runs in a non-initial user namespace (the Controller write floor, or any bwrap sandbox);
  - a verified agent client (`claude`/`codex`/`grok`/`agy`) is in its `/proc` ancestry.
  `deliver request/recover --execute` still runs its own grant-bound delivery for a plain agent caller, but refuses inside a user namespace. A Claude `!` command counts as an agent caller, so run host-only verbs from your own terminal.
- Security note: residual risk outside the declared threat model is a same-UID agent that deliberately detaches from its ancestry through a user service manager (`systemd-run --user`, `at`, cron).

## 1.4.4 - 2026-11-30

- Fixed (AT-A): replaced ephemeral CLI-PID creator binding in `bare_client_session` with kernel-verified `/proc` native Provider ancestor identity (`agy`/`claude`/`codex`/`grok`, rejecting generic shells, `python`, `systemd`, `init`, `tmux`, `screen`, `sshd`, forbidden `qoder-cn`, and self-reported `session_id` env) persisted in `caller_binding.provider_ancestor`, enabling cross-CLI `request -> status/list/recover/same-key idempotent retry` for the same live Agent while denying other Agents and plain shells, plus lawful host-signed `continue_task` recovery continuity (`continued_from_delivery_ids` / `continued_from_provider_ancestor`).
- Fixed (AT-B): `_resolve_delivery_principal` now fails closed (`UNTRUSTED_CALLER_CONTEXT`) whenever a Controller-managed linked worktree receives explicit `host-check` refusal, expired/wrong lease or holder, missing allocation, failed lineage, or explicit linked-worktree `describe` error, eliminating implicit fallback to `bare_client_session` while preserving genuine bare canonical/off-repo sessions.
- Added: machine-executable `drive-grant/v1` enforcement (`allowed_clients`, `allowed_source_roots` + `allow_task_outbox`, `allowed_task_id_patterns`, exact one-shot `pinned_source_file` with `path`/`sha256`/`size_bytes`/`single_use`, and explicit `quota_scope="per_delivery"`) intersected across `task scope ∩ provider permissions ∩ grant source scope ∩ target folder grant` with full revocation propagation and 100% backward compatibility with existing signed HMAC grants, exposed on `agent-session grant register`.
- Fixed (Track 0): `continue_task` now queries `worktree-controller integration-queue --repo <repo> --all --json` as fallback to populate `reference_handoff.integration_intent` accurately and emits `lawful_continuation_path` in `task-continuation-brief/v1`.
- Added (Track C): real multi-client adapter layer (`src/agent_toolchain/client_adapters.py`), full Claude Code `2.1.332` `PreToolUse` protocol enforcement across all tool classes in `research_guard.py` (with `0400` session-scoped `--settings` + `--strict-mcp-config`, `sandbox.enabled=false`, zero mutation of global `~/.claude/settings.json`), `launch_workspace_client_session` in `research_workspace.py`, Codex & Grok adapter/lineage/recovery wiring, and enriched 7-capability `agent-session clients` matrix keeping unaccepted client modes honestly at `pending_acceptance` and `qoder-cn` strictly forbidden.

## 1.4.3 - 2026-11-29

- Fixed: unified `task-admission/v1` source-root resolution in `artifact_delivery.py` (`_resolve_admitted_task_source_roots`) to reuse formal `task_mode`, `write_scope.{outbox_dir,outbox_dev,outbox_ino}`, and `repository_scope.worktree_path` fields, validating task state and outbox `(st_dev, st_ino)` against directory replacement while retaining legacy record compatibility.
- Fixed: unified caller principal resolution and task/session isolation across `deliver request`, `status`, `list`, and `recover` (`strict_crs`, verified `managed_worktree_agent`, `bare_client_session`, explicit `host_admin`), closing cross-task listing and recovery leaks, enforcing fail-closed `host-check` refusal handling, and gating global manifest listing behind host-admin-only `deliver list --all` (blocked in guarded sessions).
- Added: end-to-end strict `canonical-readonly` automatic host artifact delivery (`governance/v1/deliveries/.dispatch-trigger`, `request_delivery_host_dispatch`, `dispatch_pending_deliveries`, host CLI `agent-session deliver dispatch-pending`, and unified systemd user `.path`/`.service` dispatcher support), crash-safe one-by-one `CLAIMED` + `/proc` `claim_owner_process` recovery in both Research Jobs and Artifact Deliveries, real `--wait` polling, and mode-aware reachable `next_steps`.
- Fixed: `probe_coordination_live` canonical remediation guidance and extended `continue_task` / `agent-session task continue` with read-only `--reference-handoff-worktree` binding for frozen `HANDOFF_READY` / `PRESERVED` checkouts without mutating their lifecycle or queued integration intents.
- Added: inner `/usr/bin/bwrap` read-only compute sandbox (`src/agent_toolchain/canonical_sandbox.py`, `research-workspace _canonical-exec`, and `research_guard.py` `inner-bwrap-v2` routing with explicit `INNER_BWRAP_COMPUTE_BOUNDARY_ONLY` / `outer_client_kernel_isolated: false` boundary declaration) isolating read-only repo analysis with sole writable `outbox_dir`, masked `.env`/`.runtime`/`holdout`, and `--unshare-net`.
- Added: `drive_grant_ref` (backward-compatible with legacy `drive_parent_grant`) and structured `correlation_refs` (`wc_ref=null` for research/read-only tasks) across `research_jobs.py` and `artifact_delivery.py`.
- Changed: upgraded `workflow_health.py` `guard_delivery_coherence` from static keyword matching into 3 explicit evidence tiers (`config_observed`, real read-only `PreToolUse` hook subprocess probes `guard_probe_passed`, and timestamped `acceptance-receipts.json` `e2e_verified`).

## 1.4.2 - 2026-11-29

- Fixed: `agent_session._launch_managed_worktree` and `launch_admitted_task` now always generate and forward an explicit non-empty `--run-id` to `worktree-session` (defaulting to `agtrun-<hex>`), closing the Nexus `authenticate()` `coordination_no_verified_agent_session` refusal caused by `holder.run_id=null` leases.
- Added: structured pre-launch Nexus coordination readiness checks (`artifact_delivery.evaluate_coordination_readiness`, integrated into `agent-session readiness` and `admit` with optional `--require-coordination-ready`) explicitly separating `development_admission_readiness`, `managed_topology_ready` (including `agy-worktree` `--sandbox` PID-namespace conflict detection, Controller `ACTIVE` lifecycle, and live lease conflict inspection), `provider_identity_verification` (`REQUIRES_LIVE_HOSTED_SESSION`, never forged pre-launch), and `nexus_write_readiness`, plus live `agent-session coordination probe` delegating to real `qp-nexus coordination provider-probe`.
- Added: controlled legacy/old-session continuation (`artifact_delivery.continue_task` and `agent-session task continue`, plus continuation brief support in `task handoff`) preserving origin conversation/session metadata, validated read-only checkpoint paths, and governance matter IDs in `0600` SHA-256-bound continuation briefs (`AGENT_SESSION_CONTINUATION_BRIEF`), refusing live-lease preemption (`WRITER_LEASE_HELD`) and frozen/canonical checkouts while supporting explicit owner-matched CAS `worktree-controller resume` for `RETAINED` worktrees.
- Added: strict `canonical-readonly` Research Jobs host-execution decoupling (`research_jobs.request_host_dispatch`, `dispatch_pending_jobs`, `install_job_dispatcher`, and host-only `research-workspace job {dispatch-pending,install-dispatcher}`) using optional host-installed systemd user `.path`/`.service` units (`agent-toolchain-research-jobs.{path,service}`, strictly unactivated by default pending host-admin review) so strict `canonical-readonly` `job submit --run`/`--wait` can dispatch HMAC-signed jobs outside AGY's terminal sandbox without introducing any generic host command proxy.
- Added: zero-daemon unified controlled artifact delivery (`artifact_delivery.request_controlled_delivery`, `status_delivery`, `recover_delivery(..., execute=True)`, `reconcile_remote_delivery`, exposed via `agent-session deliver {request,status,recover,reconcile-remote}` and admitted strictly in `research_guard.py` for `canonical-readonly` sessions only) enforcing registered ACTIVE `drive-grant/v1`, UTF-8 Chinese filename support, strict source-root & canonical-repo refusal, kernel `/proc` caller binding, idempotency conflict detection, mandatory dry-run + 1 MiB resumable upload + Size/MD5 readback, honest `REQUESTED_AWAITING_HOST_EXECUTION` inside strict CRS, and host-admin-only zero-reupload `RECONCILED_EXTERNAL_READONLY` reconciliation (`pre_upload_checks.* = false`).
- Fixed: single-source Drive grant revocation closure in `research_jobs._assert_job_policy_active`, `research_jobs.register_policy`, and `research_workspace._verify_drive_grant_authority_active`, blocking legacy unlinked policies (`drive_grant_id=null`) whenever all matching `drive-grant/v1` authorizations for the target `(remote, folder_id/prefix)` are REVOKED, and enforcing `allowed_modes` plus monotonic byte quota caps (`policy <= grant`) for linked policies.
- Added: pure read-only composite deployment health checks in `workflow_health.py` (`toolchain_self_state`, `controller_consumer_state` detecting core-vs-consumer commit drift, `client_runtime_and_coherence_state` checking client runtimes/hooks/launchers without spawning external client CLIs and validating guard x delivery x grant x policy coherence, plus `health_grade`, `warnings_count`, `baseline_fingerprint_provided`, `fingerprint_status`, and `tool-skill-sync doctor --strict-warnings`).
- Changed: added explicit `nexus_coordination_write` entries to `client_compatibility_matrix()` (`supported_via_managed_worktree` for `agy`/`codex`/`claude`/`grok`, `forbidden` for `qoder-cn`) while keeping unaccepted `codex`/`claude`/`grok` Research Workspace and guarded canonical-readonly launches at `pending_acceptance`.

## 1.4.1 - 2026-11-28

- Fixed: hardened `rclone copy` upload flags in both `research_workspace.deliver_from_workspace` and `artifact_delivery.execute_delivery` from `--timeout 20s --contimeout 10s --retries 1` to `--timeout 120s --contimeout 30s --retries 1 --low-level-retries 1 --transfers 2 --drive-upload-cutoff 256k --drive-chunk-size 1M`, switching multi-hundred-KiB/multi-MiB Google Drive uploads from monolithic multipart POSTs to idempotent 1 MiB resumable chunks so high-latency/proxied uploads neither time out awaiting response headers nor spawn duplicate same-name remote objects via rclone's default low-level retries, while preserving strict fail-closed `DRIVE_REMOTE_AMBIGUOUS` readback verification.

## 1.4.0 - 2026-11-28

- Added: autonomous Research Job orchestration and HMAC-signed host policy authority (`src/agent_toolchain/research_jobs.py`, `research-policy/v1` and `research-job/v1`) exposed via `research-workspace policy {register,inspect,list,revoke}` (host-admin only) and `research-workspace job {submit,status,run,recover,cancel,result,list}` (callable safely from protected canonical checkouts without consuming Git worktrees or writer slots).
- Added: end-to-end automated research task lifecycle including idempotent contract pinning & immutable revisions, automatic Google Drive file retrieval by authorized File ID, streaming audited input staging, automatic independent Drive destination folder creation & real Folder ID binding (protecting existing archives), real in-sandbox environment preflight (`preflight_report.json`), single isolated AGY execution (`--print`) with bounded continuation and finite retries, `/proc`-liveness-verified crash recovery without privilege escalation, and automatic dry-run + upload + Size/MD5 remote readback verification.
- Changed: upgraded `research_workspace.py` readonly ingestion and delivery staging to chunked streaming copy/hashing with overlap-window secret scanning, bounded policy-configurable large-file quotas (up to 128 MiB per file / 512 MiB total), strict separation of verified public X.509 `.pem` certificates (`public_x509_certificate`) from private keys (private keys, mixed/invalid PEMs, and `.key`/`.p12`/`.pfx`/`.jks`/`.kdbx` remain hard-refused), and host-controlled verified public intermediate CA supply (`trusted_tls_ca_paths`, verified `CA:TRUE` + OS trust store chain) pinned in immutable workspace grants.
- Changed: added streaming binary framing (`"stream": true`, up to 128 MiB bounded ceiling) and host-supplied verified intermediate CA loading to `research_egress.py` and `research_egress_client.py` `download_file`, eliminating large-PDF base64 RAM spikes while preserving strict TLS (`CERT_REQUIRED`, hostname checks, TLS >= 1.2) and SHA-256 completeness checks.
- Changed: admitted strictly validated single-stage `research-workspace job` calls in `research_guard.py` (`canonical-readonly` mode only; isolated `research-workspace` sessions continue to hard-deny nested job calls) and added read-only `jobs_dir` health checks to `workflow_health.py`.

## 1.3.0 - 2026-11-28

- Added: unified task admission, reusable scoped Drive target grants, cross-mode controlled artifact delivery, and legacy-session artifact recovery module (`src/agent_toolchain/artifact_delivery.py`) implementing `drive-grant/v1`, `task-admission/v1`, and `artifact-delivery/v1` backed by host-only `0700`/`0600` HMAC authority and hash-chained signed audit logs under `~/.local/state/agent-toolchain/governance/v1/`.
- Added: structured subcommands on `agent-session` (`readiness`, `admit`, `launch`, `task {inspect,list,handoff}`, `grant {register,list,inspect,revoke}`, `deliver {submit,adopt,execute,recover,inspect,list}`, `clients`) while preserving 100% backward compatibility with `agent-session --mode ...`.
- Added: end-to-end startup readiness evaluation explicitly separating `research_execution_readiness` from `artifact_delivery_readiness` (supporting explicit `DEGRADED_DEFERRED` delivery with durable pending delivery obligation), deterministic fail-closed mode selection (`ADMISSION_MODE_AMBIGUOUS` / `MODE_CAPABILITY_MISMATCH`), zero writer-slot consumption for `research-workspace` and `canonical-readonly` even when `writer_slots_remaining=0`, and formal lifecycle mode handoff (`task handoff`) forbidding live-session privilege upgrades.
- Added: guarded `canonical-readonly` session enforcement in `research_guard.py` and `agent_session.py` (`crs-settings-<sid>.json` + `/proc`-lineage HMAC binding + `0400` `--settings` + Model-Only CONNECT proxy + admitted host outbox directory) enabling read-only repo investigations to hand off deliverables strictly inside their admitted outbox without relaxing canonical guard or granting arbitrary host shell / `rclone` access.
- Added: idempotent lost-receipt recovery in both `artifact_delivery.execute_delivery` and `research_workspace.deliver_from_workspace` (reconciling an already-attempted interrupted delivery when remote Size + MD5 match exactly, while continuing to hard-refuse fresh or mismatched overwrites with `DRIVE_OVERWRITE_REFUSED`), plus post-adoption source replacement detection (`ARTIFACT_SOURCE_REPLACED`) and extended sensitive/credential/Holdout/protected-account scanning.
- Changed: extended `workflow_health.py` read-only `doctor` diagnostics with `governance_dir` permission and authority-key checks.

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
