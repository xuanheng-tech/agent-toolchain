# Agent Toolchain

When several coding agents share a machine, they need the same tool versions and Skills, and a
way to tell which temporary files belong to each task. Agent Toolchain provides those utilities
as standalone commands. On a configured host it can also coordinate Git delivery, run long-lived
jobs and launch isolated research sessions.

The repository is `agent-toolchain`. Its [PyPI package](https://pypi.org/project/coding-agent-toolchain/)
is `coding-agent-toolchain`.

Current source version: **1.4.17**.

## Included CLIs

| Command | Use it to | Environment |
| --- | --- | --- |
| `tool-skill-sync` | Check installed tools against the compatibility catalog and sync shared Skills across clients. | Local tool installations |
| `tool-temp-dir` | Create a registered task directory and preview which files cleanup would remove. | Local POSIX filesystem |
| `wc-deliver` | Submit a committed worktree, verify a candidate and publish its integration. | Governed repository with Worktree Controller, Snapshot Runner and Git Finalizer |
| `agent-child` | Start a named job and reconnect later for its logs or exit status. | Linux with a systemd user manager (254+) |
| `research-workspace` | Stage inputs, run research jobs outside a repository and archive the results. | Configured Linux host with bubblewrap and host admission |
| `agent-session` | Select a session mode, check admission and deliver artifacts under a scoped grant. | Configured host and supported agent client |

## Quick look

Create a registered scratch directory and keep the path printed in its JSON receipt. The second
command previews cleanup while leaving the directory in place.

```bash
task_dir=$(
  tool-temp-dir create readme-demo |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["path"])'
)
tool-temp-dir dry-run-cleanup "$task_dir"
```

Selected fields from a run on an empty directory (the generated path changes on each run):

```json
{
  "command": "dry-run-cleanup",
  "entry_count": 0,
  "ok": true,
  "path": "/tmp/tool-task-readme-demo-37e3fd554b6780e5",
  "regular_file_bytes": 0
}
```

## Requirements

The Python commands use the standard library on Python 3.12–3.14. Repository checks require
Git on `PATH`. Sandboxed research requires Linux and `/usr/bin/bwrap`. The verified platform
is Ubuntu 24.04 LTS with Python 3.12.

## Installation

Install the six commands from PyPI in a Python environment:

```bash
python -m pip install coding-agent-toolchain
tool-temp-dir --version
```

From a source checkout, use `uv tool install .` or `python -m pip install .`.
The repository-root wrappers also work directly, for example `./tool-temp-dir --version`.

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

The compatibility catalog uses contract v6 and `ToolSkillManifest` v2 pins. The tool can stage
`ToolReleaseBundle` updates atomically, activate or roll back a deployment and expose shared Skills
to Codex, Claude, Gemini, Cursor, Qoder and Qoder CN. Its read-only doctor checks instructions,
the external Worktree Controller runtime, research workspaces and research jobs.

### Cleaning up a task directory

After reviewing the preview in [Quick look](#quick-look), run `tool-temp-dir cleanup "$task_dir"`
in the same shell. Cleanup checks the registered owner, path, device and inode. It also checks
symlinks, mount points, active Unix sockets and explicitly identified pytest base directories.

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

`submit` publishes the exact feature commit. `land` checks the mainline baseline and requires
a complete, untruncated branch review. Its exit code distinguishes publication, candidate release,
source release and branch retirement outcomes (`0`, `1`, `3`, `4`, `5`).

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
See the [child launch skill](https://github.com/xuanheng-tech/agent-toolchain/blob/main/skills/agent-child/SKILL.md). To run the host integration test
with a disposable service and a short Python command, run this from the checkout:

```sh
AT_TEST_AGENT_CHILD_SYSTEMD=1 python3 -B -m unittest discover -s tests -p test_agent_child.py
```

## Reading Google Drive from a session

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

## Research workspace and session governance

`research-workspace` manages off-repository workspaces (`research-workspace/v1`), host-signed
policies (`research-policy/v1`) and jobs (`research-job/v1`). Use `policy` to register, inspect,
list or revoke a policy. Use `job` to submit, run, inspect, recover or cancel work and retrieve its result.

- **Inputs and audit.** A host-only HMAC key with mode `0600` signs policy, and audit records are
  hash-chained. Read-only input snapshots stream through overlapping secret scans. Policy limits
  are up to 128 MiB per file and 512 MiB total. Public X.509 PEM certificates are verified and
  private keys are refused.
- **Execution and network.** Worktree Controller admits the host execution. The inner process
  runs in bubblewrap with a temporary root and isolated network. For `public-data`, a Unix socket
  streams binary frames up to the 128 MiB transfer limit with SHA-256 verification. The host
  verifies public intermediate TLS CAs before injecting them.
- **Jobs and delivery.** Jobs support bounded continuation with a single AGY client and crash
  recovery. Each job binds its own Drive folder ID. Delivery refuses overwrites, reconciles
  partial failures and reads back remote size and MD5. Archiving seals directories to `0500`
  and files to `0400`.

`agent-session` checks readiness and routes admitted tasks to `canonical-readonly`,
`managed-worktree` or `research-workspace`. Its public contracts cover admission
(`task-admission/v1`), reusable Drive target grants (`drive-grant/v1`) and cross-mode artifact
delivery (`artifact-delivery/v1`), including recovery of artifacts from legacy sessions.

- **Admission.** Isolation is fixed at launch. AGY hook, protocol and version checks must pass.
  A research workspace admits one active research session. Canonical-readonly sessions fence their
  outbox and permit only the supported research-job submission interface. Session admission refuses
  `qoder-cn`.
- **Process identity.** Session bindings combine process ancestry from `/proc` with a command-line
  HMAC. Process groups and `PR_SET_PDEATHSIG(SIGKILL)` govern child lifetime. Model traffic uses
  HTTP CONNECT. Lost delivery receipts can be recovered idempotently after remote size and MD5 checks.
- **AGY isolation.** The outer session relies on a trusted, cooperating AGY client. The inner job
  runs under kernel-enforced bubblewrap isolation.

## Codex research acceptance on a configured host

This experimental workflow records acceptance for a specific host, client version and network profile.
From a host terminal or an unguarded host agent, supply a unique run ID and a registered test delivery grant permitting
Codex research and host adoption of the generated file. The same host callers can register and
revoke signed research policies. Guarded sessions, agent-child services and sandbox processes
are refused for all three operations.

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
The research hook uses synchronous `onFailure = "block"`. Model requests use namespace-local
loopback and a dedicated Unix socket. The host chooses one of two authenticated transports.

- An installed inference-only Responses gateway at `/run/user/<uid>/agent-toolchain/codex-responses.sock`
  takes precedence. Its operator authenticates upstream and disables provider-hosted tools.
- On a host with an approved HTTPS Responses endpoint, install a private, user-owned curl profile at
  `~/.config/agent-toolchain/codex-responses.curl` (mode `0600`). Configure a single complete
  Responses URL and the endpoint's approved host-side authentication. For example, an mTLS endpoint
  uses curl's `url`, `cert`, `key` and, when required, `cacert` options. AT starts a per-session
  Unix listener and invokes `/usr/bin/curl` with this profile. The gateway accepts streamed text
  inference and local tool calls, forces `store=false`, and filters inbound and outbound headers.
  Only the socket is mounted in the workspace. The host removes it at session exit.

The Codex 0.173.0 ChatGPT login belongs to the host client. A CONNECT allowlist or a proxy environment
variable supplies connectivity alone. A host that has only this login still requires an authenticated
inference transport. [Codex gateway authentication](https://learn.chatgpt.com/docs/enterprise/connect-to-a-gateway)

For `public-data`, pass `--network-profile public-data` to acceptance. Both native runs use
`workspace-write` with `sandbox_workspace_write.network_access=true` inside the outer bwrap
network namespace. Public data goes through the mounted Unix broker with the registered domain
allowlist. The native probe must receive its denied-domain response and observe direct network denial.
Offline runs retain Codex's restricted networking. Each profile requires a current host acceptance
receipt for the installed Codex version and boundary.

After a successful host acceptance for the requested profile, launch a workspace registered to Codex:

```sh
agent-session --mode research-workspace --client codex --workspace-id "$workspace_id"
```

For a single turn, append `-- "your prompt"`. The default model is `gpt-6.2-astra` with
`xhigh` effort. Signed research jobs use their declared model and effort. Job execution
also checks the signed policy and uses the same confined launcher for every segment.

## Pinned Compatibility Baseline (`toolchain_compatibility.json` v6)

The repository carries `toolchain_compatibility.json` (`toolchain_contract_version: 6`) and manifest pins under `manifests/`:

| Tool | Pinned Version | Contract Version |
| --- | --- | --- |
| `context-loader` | `1.4.1` | `4` |
| `snapshot-runner` | `2.7.3` | `5` |
| `git-finalizer` | `2.1.3` | `11` |
| `worktree-controller` | external runtime through `1.41.7` | CLI `37..64`, storage `4..5`, adapter `3` |

## Development

```bash
just lint
just test
ruff check src tests
python3 -B -m unittest discover -s tests -p 'test_*.py' -v
```

## License

Licensed under the [Apache License 2.0](https://github.com/xuanheng-tech/agent-toolchain/blob/main/LICENSE).
