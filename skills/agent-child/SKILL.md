---
name: agent-child
description: Run an explicitly authorized long-lived child agent in a named systemd user unit and reconnect a time-limited observer to it.
---

# Long-running child agents

Use the task's existing authorization, client launcher, model, permissions and work directory.
Choose a unique unit name for each run. On a Linux host with AT 1.4.7 and a systemd user
manager, submit the approved command once. Pass each argument separately after `--`.

```sh
agent-child start "$run_name" --cwd "$checkout" -- "$launcher" "${launcher_args[@]}"
agent-child wait "$run_name"
```

A Monitor may run `wait` with its usual deadline. If it expires, reattach with the same
`wait` command. Use `agent-child status "$run_name"` or `agent-child logs "$run_name" 80`
to inspect progress. Read the recorded `result`, `code` and `status` before reporting success.
Use `agent-child stop "$run_name"` when the task calls for cancelling the child itself.
