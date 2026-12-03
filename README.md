# Agent Toolchain

Standalone, zero-dependency pure-Python CLI suite for coding-agent toolchain compatibility verification, Skill synchronization, governed worktree delivery, deployment diagnostics, and safe `/tmp` task directory management.

Current source version: **1.4.14**.

## Overview

`agent-toolchain` extracts the shared toolchain governance and workspace utilities into an independent package (`agent_toolchain`, published on PyPI as `coding-agent-toolchain`) decoupled from Git Finalizer's delivery engine while preserving full CLI and schema compatibility:

- **`tool-skill-sync`**: Validates `toolchain_compatibility.json` (contract v6) and `ToolSkillManifest` v2 pins across `context-loader`, `snapshot-runner`, and `git-finalizer`; manages atomic `ToolReleaseBundle` staging, production activation/rollback, multi-client Skill exposure (`codex`, `claude`, `gemini`, `cursor`, `qoder`, `qoder-cn`), and read-only `doctor` deployment/instruction/Research-Workspace/Research-Jobs diagnostics (including external `worktree-controller` runtime checks).
- **`tool-temp-dir`**: Creates and safely cleans up user-owned, registered `/tmp/tool-task-<prefix>-<hex>` task directories with strict symlink, device/inode, mount-point, active Unix socket, and explicit pytest basetemp guards.
- **`wc-deliver`**: Chains `worktree-controller`, `snapshot-runner`, and `git-finalize` for one committed task across `submit` (first-push `--publish-existing-branch` or fast-forward `--resume-publish`, never force-push) and `land` (exact mainline baseline check, strict `branch-review` verification that never auto-accepts `bounded`/truncated snapshots, optional opt-in `--register-reproducible-venv` for verified `.venv/` directories, leased main publication, and 4-stage closeout verification with distinct exit codes `0/1/3/4/5`).
- **`research-workspace`**: Manages formal `research-workspace/v1` isolated off-repo research workspaces, host-signed `research-policy/v1` authorization policies (`policy register/inspect/list/revoke`), and autonomous end-to-end `research-job/v1` job lifecycle orchestration (`job submit/run/status/recover/cancel/result/list`). Backed by host-only `0600` HMAC authority, hash-chained audit logs, streaming audited read-only input snapshots (up to policy-bounded 128 MiB single file / 512 MiB total with overlapping-window secret scanning and strict public X.509 `.pem` verification while hard-refusing private keys), host-verified public intermediate TLS CA injection, fail-closed `/usr/bin/bwrap` `--tmpfs /` + `--unshare-net` execution with Worktree Controller `host-execution` admission, binary-framed streaming AF_UNIX `public-data` egress (up to 128 MiB with SHA-256 verification), automatic independent Drive folder creation & Folder-ID binding, bounded single-AGY continuation and crash recovery, overwrite-refusing Drive delivery with partial-failure reconciliation and remote Size + MD5 readback, and post-archive `0500`/`0400` sealing.
- **`agent-session`**: Unified task admission, readiness, three-mode session router (`canonical-readonly`, `managed-worktree`, `research-workspace`), reusable scoped Drive target grant registry (`drive-grant/v1`), cross-mode controlled artifact delivery, and legacy-session artifact recovery (`task-admission/v1`, `artifact-delivery/v1`). Enforces fixed launch-time isolation, fail-closed AGY hook/protocol/version preflight, single active research session slot per workspace, guarded `canonical-readonly` outbox fencing and strictly whitelisted `research-workspace job` submission without relaxing canonical guard, `PR_SET_PDEATHSIG(SIGKILL)` + PGID lifecycle control, Model-Only HTTP CONNECT egress, `/proc`-lineage + cmdline HMAC session bindings, idempotent lost-receipt recovery with remote Size + MD5 readback, and hard refusal of forbidden clients (`qoder-cn`). Note: outer AGY isolation is a cooperative fence on a trusted AGY client paired with kernel-isolated `/usr/bin/bwrap` inner execution (not full kernel isolation of the outer AGY process itself) and must not be extended to untrusted clients.

## Long-running child agents

`agent-child` runs an authorized command in a transient systemd user service (systemd 254+
on Linux). The service manager owns the child. An observer such as Monitor can time out
and reconnect by name while the same job continues.

```bash
agent-child start example-01 --cwd "$PWD" -- /bin/sh -c 'sleep 5; exit 3'
agent-child status example-01
agent-child logs example-01 40
agent-child wait example-01
```

Here `wait` prints `result=exit-code code=exited status=3`. Its own exit code reports whether
it found the result. `agent-child stop example-01` explicitly stops a running unit.
Use a unique name for each concurrent run. A later successful start with the same name replaces
the previous result. `ExecStopPost` atomically writes the result under
`${XDG_STATE_HOME:-$HOME/.local/state}/agent-child/<name>.result` before systemd collects the unit.
The launcher forwards PATH, HOME, LANG and upper/lowercase HTTP_PROXY, HTTPS_PROXY, ALL_PROXY and
NO_PROXY by name. Supply command arguments after `--`. The child uses the host user manager and
the existing client's permission settings. Host-only AT operations require a separate host terminal.
See the [child launch skill](skills/agent-child/SKILL.md). To run the host integration test
with a disposable service and a short Python command, run this from the checkout:

```sh
AT_TEST_AGENT_CHILD_SYSTEMD=1 python3 -B -m unittest discover -s tests -p test_agent_child.py
```

## Codex research acceptance

From a host terminal, supply a unique run ID and a registered test delivery grant permitting
Codex research and host adoption of the generated file.

```sh
agent-session accept-codex-research --run-id native-01 --drive-grant-id research-test
```

The command uses synthetic inputs in a single-use research workspace. A scripted native
Codex run checks the hook and permission decisions. An independent process-level check in
the same mount namespace verifies that a sealed host fixture is absent and a registered
input is read-only after a callback failure. The host then removes the generated artifact.
A second native Codex run uses the production model transport to recreate the challenge.
The host checks the bytes, verifies the test Drive delivery and archives the workspace
before recording the accepted client version and network profile. Check the result with `agent-session clients`.

The production launcher runs Codex CLI 0.173.0 or later and its children in the workspace
bwrap namespace. The work directory is writable, staged inputs are read-only, the client
gets a temporary CODEX_HOME, and network access follows the registered workspace profile.
The research hook uses the synchronous `onFailure = "block"` setting. The host must
provide a dedicated authenticated inference gateway at
`/run/user/<uid>/agent-toolchain/codex-responses.sock`. Its contract is HTTP Responses
inference only, with upstream credentials held by the gateway and remote tools disabled.
The sandbox connects to this socket through namespace-local loopback. General proxies,
shell services and Codex app-server control sockets have a different protocol and authority.
An unavailable gateway or a changed Codex version requires host attention. An offline
fixture cannot authorize production. [Codex gateway configuration](https://learn.chatgpt.com/docs/enterprise/connect-to-a-gateway)

For `public-data`, pass `--network-profile public-data` to acceptance. The broker binds a reserved test domain. The native client must receive its denied-domain response through the workspace data socket. Codex 0.173.0 on Linux denied this socket in the native tool sandbox in testing. An offline receipt only enables offline workspaces.

After a successful host acceptance for the requested profile, launch a workspace registered to Codex:

```sh
agent-session --mode research-workspace --client codex --workspace-id "$workspace_id"
```

For a single turn, append `-- "your prompt"`. The default model is `gpt-6.2-astra` with
`xhigh` effort. Signed research jobs use their declared model and effort. Job execution
also checks the signed policy and uses the same confined launcher for every segment.

## Requirements

- **Python**: `>=3.12,<3.15` (pure Python standard library only; zero runtime dependencies).
- **OS & Tools**: POSIX/Linux environment with `git` on `PATH` (for repository checks) and `/usr/bin/bwrap` (for `research-workspace` sandboxing). Verified on Ubuntu 24.04 LTS with Python 3.12.

## Installation

From the source checkout, install with uv:

```bash
uv tool install .
```

Or using `pip`:

```bash
python -m pip install .
```

From a local source checkout, thin executable wrappers are available directly at the repository root:

```bash
./tool-skill-sync --version
./tool-temp-dir --version
./wc-deliver --version
./research-workspace --version
./agent-session --version
./agent-child --version
```

## Quick Start

### Toolchain status, contract verification, and read-only diagnostics

```bash
# Inspect source contracts vs. active installed tools
tool-skill-sync status

# Read-only deployment & instruction freshness check
tool-skill-sync doctor --repo /path/to/checkout --summary

# Source-only contract validation for a tool
tool-skill-sync check --source-only git-finalizer

# Check or sync multi-client shared Skill links
# Top-level `status` reflects managed Skill payload/lineage verification (exit 0 on PASS);
# `client_status` / `clients_summary` report independent multi-client exposure (add --strict-clients to gate exit code on client exposure)
tool-skill-sync skill-check
tool-skill-sync skill-check --strict-clients
tool-skill-sync skill-install
```

### Safe registered temporary task directories

```bash
# Create a registered /tmp/tool-task-<prefix>-<16hex> directory (0700)
tool-temp-dir create my-task

# Dry-run and cleanup an owned registered directory
tool-temp-dir dry-run-cleanup /tmp/tool-task-my-task-0123456789abcdef
tool-temp-dir cleanup /tmp/tool-task-my-task-0123456789abcdef
```

### Reading Google Drive from a session

In a guarded canonical-readonly session, run a direct data command such as
`rclone lsjson --max-depth 1 'drive:folder'` or `rclone copyto 'drive:folder/report.pdf' <outbox>/report.pdf`.
The hook executes the system rclone in bwrap with the admitted checkout mounted read-only,
any admitted outbox writable, and the user's configured remotes available. This process shares the host
network, uses the launching user's proxy settings and can refresh its configuration in
`~/.config/rclone`. Other compute commands retain their private network namespace. Use a
configured remote and local paths under the admitted roots. This entry point supports file
operations and their data options. Client setup, server commands and external helper options
are outside its scope.

For a session-scoped, grant-verified read, use `agent-session fetch`. The session queues a signed request. The host user service verifies the grant and downloads the file with its own rclone configuration. Research jobs continue to stage their declared `drive_inputs` under the job's signed policy.

An ordinary host agent or terminal can install the fixed dispatcher units and register a read grant. These operations require the initial user namespace outside guarded sessions. Replace the quoted placeholders. The lookup must return exactly one real folder ID.

```bash
research-workspace job install-dispatcher
remote='<remote>:'
folder='<top-level-folder-name>'
folder_id=$(rclone lsjson --dirs-only --drive-skip-shortcuts "$remote" |
  jq -er --arg name "$folder" '[.[] | select(.IsDir and .Name == $name) | .ID] | select(length == 1) | .[0] | strings | select(length > 0)') &&
agent-session grant register --access read --grant-id '<grant-id>' \
  --prefix "${remote}${folder}" --folder-id "$folder_id" \
  --allowed-client agy --allowed-client codex --allowed-client claude
```

```bash
agent-session fetch request --grant-id '<grant-id>' --file-id '<drive-file-id>'
agent-session fetch list
agent-session fetch status --fetch-id '<fetch-id>'
```

On `READY`, open `receipt.inbox_path`. The receipt identifies the source file, parent IDs, remote modification time, source MIME type, downloaded size, MD5 and SHA-256. Native Google Docs export as DOCX. Use `--name <filename>` on the request to choose a local name. The inbox is outside the checkout, under the session's directory in `~/.local/share/agent-toolchain/inbox`. A failed request reports its error code through status.

Existing and default grants authorize delivery only. Register a separate `--access read` grant for fetches. It uses the existing client, mode and task constraints. The worker walks real child IDs from the pinned folder, skips shortcuts and rechecks the chain before publishing. Add a repeatable `--read-file <parent-id>/<file-id>` at registration to authorize an individual file elsewhere. The parent locates metadata on rclone 1.60 and grants access only to that file. A moved explicit file needs an updated locator if it is outside the grant subtree. `--single-use` consumes a read grant on the first verified fetch. `agent-session grant revoke --grant-id <grant-id>` stops pending and future reads. A completed fetch remains a local snapshot. The default file limit is 50 MiB, capped at 128 MiB.

### Governed worktree delivery (`wc-deliver`)

```bash
# Submit a committed task checkout (first push or fast-forward resume, handoff, enqueue, claim)
wc-deliver --repo /path/to/repo --owner my-agent submit \
  --path /path/to/worktree --module core --client-id claude-code --session-id sess-1

# Verify mainline baseline + Snapshot Runner branch-review, validate, publish, release, and retire branch
wc-deliver --repo /path/to/repo --owner my-agent land \
  --candidate-allocation <alloc-id> --tests-receipt-id <tests-id> \
  --validation-evidence-id <evidence-id> --task-branch feat/my-task

# Explicit opt-in for a verified rebuildable candidate .venv/ (never auto-deletes unknown files)
wc-deliver --repo /path/to/repo --owner my-agent land \
  --candidate-allocation <alloc-id> --tests-receipt-id <tests-id> \
  --validation-evidence-id <evidence-id> --register-reproducible-venv
```

With WC 1.41.0, supply the original test log with `--tests-evidence-file PATH`
when using `--tests-receipt-id sha256:<digest>`.

## Pinned Compatibility Baseline (`toolchain_compatibility.json` v6)

The repository carries `toolchain_compatibility.json` (`toolchain_contract_version: 6`) and manifest pins under `manifests/`:

| Tool | Pinned Version | Contract Version |
| --- | --- | --- |
| `context-loader` | `1.4.1` | `4` |
| `snapshot-runner` | `2.7.2` | `5` |
| `git-finalizer` | `2.1.2` | `11` |
| `worktree-controller` | external runtime through `1.41.4` | CLI `37..64`, storage `4..5`, adapter `3` |

## Development

```bash
just lint
just test
ruff check src tests
python3 -B -m unittest discover -s tests -p 'test_*.py' -v
```

## License

Licensed under the [Apache License 2.0](LICENSE).
