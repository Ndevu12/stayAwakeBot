---
description: Every saw command and flag, documented once: scan, fix, discard, investigate, audit, harden, guard, hook, auth, db, search, intro, doctor, serve, mcp, capabilities and completion.
---

# `saw` command reference

Every `saw` flag is documented here, and only here — the guides link to these pages rather than
repeating them. `saw <command> -h` states what that command is for, lists its flags, and ends
with a short `examples:` block — the same invocations used here, so the terminal and this page
agree.

```text
saw <command> [options] [TARGETS...]
```

Bare `saw` prints the welcome screen; `saw -h` lists the commands. `stayawake` is an identical long
alias, for scripts where a three-letter name might clash on `PATH`.

`saw` runs on Windows.

| Command | What it does | Writes? |
| --- | --- | --- |
| [`scan`](scan.md) | Hunt for supply-chain worms and report | read-only |
| [`fix`](fix.md) | Prepare the cleanup on a `security/auto-clean` branch; on confirmed infection also removes the installed tree in this repository | that branch; the installed tree, build outputs, and lockfile in this repository (lockfile kept on CI); pushes with `--pr` |
| [`fix amend`](amend.md) | Amend the infected commits and force-update the branches they sat on. **Force-updates the remote** | the branches that carried those commits, on the remote |
| [`discard`](discard.md) | Undo `saw fix` | git / GitHub API |
| [`investigate`](investigate.md) | Investigate a compromised GitHub account and write the incident reports | its own output folder |
| [`audit`](audit.md) | Machine hygiene, start-up surface, branch protection | read-only |
| [`harden`](harden.md) | Put saw's controls in place on this machine | this machine |
| [`watch`](watch.md) | One unattended pass: end identified code, remember the rest | this machine |
| [`guard`](guard.md) | Install and verify the SAW Guard CI gate | `check`/`drift` read-only; `setup` writes a workflow or a PR |
| [`hook`](hook.md) | Scan what a clone or pull just brought in | your global git config |
| [`govern`](govern.md) | Check a git/GitHub update before the open folder changes | the holding directory; your git for the fetch |
| [`auth`](auth.md) | Credential and capability status; register a GitHub App | local config |
| [`db`](db.md) | Manage the offline advisory database | its cache only |
| [`search`](search.md) | Find the command you want | — |
| [`intro`](intro.md) | Tour (also the bare-`saw` welcome) | — |
| [`doctor`](doctor.md) | Check the install and the GitHub credential | — |
| [`serve`](serve.md) | Stay running and answer scan and audit questions | read-only |
| [`mcp`](mcp.md) | Answer an editor's agent | read-only |
| [`capabilities`](capabilities.md) | What this saw supports, for tools that run it | — |
| [`completion`](completion.md) | Print a shell-completion script | — |

Three sections apply across commands: [remote targeting](remote.md), [report sinks](sinks.md) and
[credentials](credentials.md). Coming from the removed console scripts? See
[migrating](migrating.md).

## Global options

| Option | Description |
| --- | --- |
| `-h`, `--help` | Help for `saw` or for any command. |
| `--version` | Package version. `saw capabilities` lists what this version supports. |

## Flags shared by several commands

| Option | Where | Description |
| --- | --- | --- |
| `--json` | `scan`, `fix`, `audit`, `hook status`, `hook install`, `hook repair`, `auth status`, `doctor`, `guard drift`, `search`, `capabilities`, `govern prepare`, `govern apply` | Machine-readable output on stdout. Each document carries a [`schema_version`](capabilities.md#schema-versions). |
| `--progress=jsonl` | `scan`, `audit`, `fix`, `govern prepare`, `govern apply` | One JSON event per line on stderr, so a program can draw its own progress. The report stays on stdout. The human progress stays off stderr. See [Progress events](#progress-events). Not accepted with `fix amend`. |
| `--ask=jsonl` | `fix` | Let a program answer the questions a terminal asks during `saw fix` and `saw fix amend`. One JSON object per line: questions on stderr, answers on stdin. See [`saw fix`](fix.md). Not used for several repositories or `--remote`. |
| `-q`, `--quiet` | `doctor`, `search` | Only the essentials. |
| `-f`, `--fail` | `audit`, `guard check` | Fail the run on a warning-level issue. **`saw scan` has no `--fail`** — the last line of the report is the verdict unconditionally. |
| `--stream` | commands that show a report | Show live progress even when the output is not a terminal. With `--json`, the document stays on stdout and the steps are separate. |
| `--no-stream` | commands that show a report | Plain instant lines instead of live progress. This wins over `--stream`. |
| `-j`, `--jobs N` | `scan`, `fix`, `guard check`/`setup`/`drift` | Work on up to N repositories at once. Default `auto` (one repo sequential, several use one worker per core); `-j 1` forces sequential. On `scan` it also splits one large repository across workers. |

## Progress events

`--progress=jsonl` on `saw scan`, `saw audit` and `saw fix` writes one JSON object per line to
stderr. A program should ignore an event it does not recognise, so a later saw can add one.

| Event | What it says |
| --- | --- |
| `start` | The run began. `command` is `scan`, `audit` or `fix`. `steps`, when present, is how many steps the run will report. |
| `step` | One step. `label` is the same words the spinner shows. `id` names the step. `index` and `of`, when present, say which step this is. |
| `target` | One repository or path, in `path`. `index` and `of`, when present, say which target this is. |
| `plan` | `saw scan` and `saw govern prepare`, before a target is read: its `files`, `bytes` and `commits`, the `workers` reading it, `estimate_seconds` (saw's estimate) and `budget_seconds` (how long it may take before something is wrong; a good `--deadline`). |
| `progress` | At least every few seconds while a target is read: its `phase` (`files`, `repository`, `history`, or `targets` across several), `total`, and `done` when it is counted. While these arrive, the scan is alive. |
| `done` | The run finished. |

## Command aliases

Accepted anywhere the full verb is: `scan` → `s`, `sc`; `audit` → `au`;
`guard` → `gd`; `search` → `se`; `intro` → `welcome`; `doctor` → `d`, `doc`; `completion` → `comp`.
`fix` and `discard` and `harden` are always spelled out.

## Environment variables

| Variable | Effect |
| --- | --- |
| `GH_SECURITY_TOKEN`, `GITHUB_TOKEN`, `GH_APP_*` | Credentials — see [credentials](credentials.md). |
| `SLACK_WEBHOOK_URL`, `GITHUB_REPOSITORY` | Where `--alert` posts. |
| `STAYAWAKE_REPORTS_DIR` | Default reports directory; `-d` overrides it. |
| `STAYAWAKE_STREAM=1` | As `--stream`. `0`, `false`, `no` or `off` does not ask. |
| `STAYAWAKE_NO_STREAM=1` | As `--no-stream`. This wins over `STAYAWAKE_STREAM`. |
| `SAW_HOOK_DISABLED=1` | Skip the clone/pull hook for one command. |
| `SAW_HOOK_TIMEOUT` | Wall-clock budget for a hook scan (default 60s, `0` for no limit). |
| `SAW_NO_HISTORY=1` | Add no line to the [run history](../configuration.md#run-history). |
| `NO_COLOR`, `CLICOLOR_FORCE` | Force colour off / on. |
