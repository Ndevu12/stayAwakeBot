---
description: saw scan — hunt for supply-chain worms across repositories. Read-only. Full option reference.
---

# `saw scan`

Hunt for supply-chain worms across repositories or directories. Read-only. A repository without a
working tree is read the same way as one with a checkout. A scan of a few targets
prints its whole report to stdout, naming each finding by what it is and where it sits, including
the line when it is one entry, with a short preview of what was found; a large scan prints the
summary and writes the full report for you (see below).
`--json` carries the full evidence. Progress goes to stderr. The last line is the verdict, and
a scan that could not complete never reports clean. [`saw fix`](fix.md) removes what it finds.

```text
saw scan [TARGETS...] [-r] [--user U] [--org O] [-c FILE] [-p PATH] [-j N]
         [--json] [--progress=jsonl] [--deadline SECONDS] [--sarif FILE] [--alert] [-d DIR] [--stream] [--no-stream] [--pager]
         [--no-advisories] [-x | --external] [--deep] [--require-db]
```

| Option | Description |
| --- | --- |
| `TARGETS...` | Local paths — a repository, a directory, or a single file — or `owner/repo` slugs under `--remote`. A named folder is scanned with the repositories in it and the files none of them holds. Omit to scan configured targets, else every repository under your home folder. `saw scan .` scans the folder you are in. |
| `-p`, `--path PATH` | Another target (repeatable). |
| `-c`, `--config FILE` | Config file (default: the one saw's hooks were installed with). |
| `-r`, `--remote` | Scan GitHub repositories instead of local paths. See [Remote targeting](remote.md). |
| `--user USER` / `--org ORG` | Scan this GitHub user's / organisation's repositories (repeatable; each implies `--remote`). |
| `--json` | JSON report to stdout, with full evidence. Pipe it; it writes no file. |
| `--progress=jsonl` | Progress as one JSON event per line on stderr. The report stays on stdout. See [progress events](index.md#progress-events). |
| `--deadline SECONDS` | Stop after SECONDS. The report keeps the targets it finished and marks the rest incomplete, each with what was found in it before the stop. |
| `--sarif FILE` | SARIF 2.1.0 report for GitHub code scanning. Evidence [redacted](sinks.md). |
| `--alert` | In this pass, open/close a GitHub issue per infected repository and post a Slack summary. Bodies are evidence-free. `GITHUB_REPOSITORY` with a token, and `SLACK_WEBHOOK_URL`, say where they go; an `alerts:` section in a config has no effect. |
| `-d`, `--reports-dir DIR` | Also write `latest.json` + `latest.md` into `DIR`. Evidence redacted. |
| `-j`, `--jobs N` | Scan concurrently; see [shared flags](index.md#flags-shared-by-several-commands). A persisted report is byte-identical to a sequential run, and a worker that dies is an error, not a pass. |
| `--stream` | Show live progress even when the output is not a terminal. With `--json`, the report stays the JSON document. |
| `--no-stream` | Plain instant lines. This wins over `--stream` and `STAYAWAKE_STREAM`. |
| `--pager` | Page the report through `$PAGER` (default `less -R`). Off by default. |
| `--no-advisories` | Omit the dependency CVE section. Advisories never change the verdict, so this only quiets the output. |
| `-x`, `--external` | **Opt-in; the only flag that leaves the offline sandbox.** Also runs *installed* external auditors (`osv-scanner`, …) and folds their vulnerabilities into the advisory tier — such a tool may send your dependency list to its own servers. Absent tools are skipped; the verdict never changes. |
| `--deep` | **Opt-in, npm only:** also examine the contents of installed npm packages. Reading every dependency file adds roughly 10–60s on a large `node_modules`; the run stays offline and deterministic. |
| `--history` | Also read what the repository still **stores** — other branches, tags, earlier commits, every stash entry and what each of its checkouts holds. A file cleaned from your folder is still there and one command away (`git show`, `git clone --branch`). A payload it still stores is shown under its own heading, **Stored in history**, and as `stored_payload` in `--json`; it never changes the verdict, because nothing stored there runs on clone or on build. Slow: it reads every stored version, not the current one. A GitHub repository you name (`owner/repo`, `--org`, `--user`) is cloned whole for it, with the head of every pull request, which is slower again; a note says when the pull-request heads could not be fetched. |
| `--branches` | Also judge the files of every branch this clone holds, each as if it were checked out. See [every branch](#every-branch). |
| `--base REF` | Say of each finding whether `REF` already has it or this change brings it. For a pull request check; see [what a change brings](#what-a-change-brings). |
| `--require-db` | Fail the run when the [advisory database](../advisory-db.md) is absent, was saved by an older saw, or fails its integrity check, instead of continuing without it — for CI that must not lose advisory coverage silently. |

```bash
saw scan                                  # the repository you are standing in
saw scan ./service-a ./service-b          # specific paths
saw scan --org your-org -j 8              # a whole org, 8 repositories at a time
saw scan --json > report.json             # machine-readable, full evidence
saw scan -d /tmp/saw-reports              # opt-in redacted latest.json + latest.md
```

A finding in a commit names the branches and tags that carry it, in a line under the finding
(`on: main, dev`) and as `refs` in `--json`. When only saw's own fix branches carry it, the line
reads `only on:` and gives the `saw discard --branch` command for that repository: once the base
branch is clean, run it to remove them, and the finding goes with them.

Findings your [allowlist](../configuration.md) accepts are listed apart, under
`Accepted by your allowlist`, with the `reason` each entry gives. They do not count in the verdict
or in the number of findings. In `--json` they are each target's `accepted`, written like a finding
with its `reason`. When every target is scanned whole, `unused_allowlist_rules` holds the entries
that matched nothing in this run. An entry kept for another repository is one of them.

In `--json`, each finding says when what it matched went in, as `went_in`: the `commit`, its
committer `date` and `how` saw knows it.

| `how` | The commit |
| --- | --- |
| `commit` | The finding is in that commit. |
| `added` | The commit that added the text the finding matched to its file. A later edit of the same line or file does not move it; if the text was removed and brought back, it is the commit that brought it back. |
| `line` | The last commit that wrote the finding's line, when saw has no matched text to search for. |
| `files` | The last commit that changed the finding's file, one of its `related_paths` or `payload_paths`, or the tasks file that runs its script. |

`went_in` is `null` when the history cannot tell, and a note says why: a file that differs from
the last commit or was never committed, a shallow clone (check out with full history, such as
`fetch-depth: 0` on GitHub Actions), a link, anything inside `.git`, or too many findings to date
in time. `line` and `files` name the last commit to touch the content, which may be a later edit.
`went_in` says what the repository's stored history says. The `date` is the one recorded in the
commit, which whoever made it can set, and history rewritten inside a local `.git` can name other
commits: do not use either to decide whether a finding is new. Use `--base` for that.

## Every branch

```bash
git fetch
saw scan . --branches
```

Use this to ask whether any branch somebody could check out is unsafe today. Every check of a normal
scan reads each branch, install scripts and folder-open tasks included, and what it finds counts in
the verdict. Each version of a file is read once, so branches that share most of their files cost
little.

Each finding names the branches that have it: in the line `on: main, dev` under it, and as `refs` in
`--json`. A finding with no branch is only in the files you have checked out. The last commits of your
own branches and of the ones you fetched are read, so run `git fetch` first.

A branch with anything that cannot be read is listed, and the result is then not clean. In `--json`, `branches`
holds the names in `judged` and `unread`.

`--history` answers another question: what the repository still stores, in earlier commits too. It
never changes the verdict. `--branches` does not go with `--base` or `--remote`.

## What a change brings

```bash
saw scan . --base refs/remotes/origin/main
```

Each finding then says `already in the base` or `brought by this change`, and holds `pre_existing`,
`true` or `false`, in `--json`. The verdict covers the whole repository, with or without `--base`.
Each result in `--json` also holds `base`: the `ref` you gave and the `commit` it was at.

| Finding | It is already in the base when |
| --- | --- |
| In a commit | The commit is in the history of the base, and the change does not put back a file it wrote. |
| In a file | The base has the same finding, and the change does not edit that file or another one the finding reads. |
| In a dependency | The base's lockfile names the same version of the package. |

Every other finding counts as brought by this change. That includes each finding when the repository
does not hold `REF`, and each finding in a commit when the clone is shallow: check out the full
history (`fetch-depth: 0` on GitHub Actions). A repository inside yours that your own commits hold,
such as a submodule, counts as brought too: its branches are not your base.

A finding in a commit that only another branch holds, in neither the base nor the history checked
out, says `in history this checkout does not hold` and holds `"outside_checked_out_history": true`.
The change did not bring it and cannot remove it. In a shallow clone, or when git gives no answer,
it counts as brought by this change.

A payload the base already has stays `already in the base` when the change starts to run it. Clean
your default branch first, so that nothing there is left to run. In a check, treat a result with an
`error`, or with no `commit` in `base`, as one that brings something.

Give the whole name of your default branch, `refs/remotes/origin/main`, or a whole commit id. A short
name such as `main` is refused, because a pull request can bring a branch or a tag of that name. A
pull request can also go into a branch that anyone with push access made, so compare with the
default branch.

On a terminal, a long sweep streams each target as it completes. A large sweep keeps the terminal to
a bounded dashboard and moves per-finding evidence into a written report, whose path is printed on
stderr — nothing is lost to scrollback, and you are never dropped into a pager. See
[the report a long scan writes for you](sinks.md#the-report-a-long-scan-writes-for-you) for where
that file lands and how long it survives.
