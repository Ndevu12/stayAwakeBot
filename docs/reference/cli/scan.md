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
         [--no-advisories] [-x | --external] [--deep] [--require-db] [--base COMMIT]
```

| Option | Description |
| --- | --- |
| `TARGETS...` | Local paths — a repository, a directory, or a single file — or `owner/repo` slugs under `--remote`. Omit to scan configured targets, else every repository under your home folder. `saw scan .` scans the folder you are in. |
| `-p`, `--path PATH` | Another target (repeatable). |
| `-c`, `--config FILE` | Config file (default: the one saw's hooks were installed with). |
| `-r`, `--remote` | Scan GitHub repositories instead of local paths. See [Remote targeting](remote.md). |
| `--user USER` / `--org ORG` | Scan this GitHub user's / organisation's repositories (repeatable; each implies `--remote`). |
| `--json` | JSON report to stdout, with full evidence. Pipe it; it writes no file. |
| `--progress=jsonl` | Progress as one JSON event per line on stderr. The report stays on stdout. See [progress events](index.md#progress-events). |
| `--deadline SECONDS` | Stop after SECONDS. The report keeps the targets it finished and marks the rest incomplete. |
| `--sarif FILE` | SARIF 2.1.0 report for GitHub code scanning. Evidence [redacted](sinks.md). |
| `--alert` | In this pass, open/close a GitHub issue per infected repository and post a Slack summary. Bodies are evidence-free. |
| `-d`, `--reports-dir DIR` | Also write `latest.json` + `latest.md` into `DIR`. Evidence redacted. |
| `-j`, `--jobs N` | Scan concurrently; see [shared flags](index.md#flags-shared-by-several-commands). A persisted report is byte-identical to a sequential run, and a worker that dies is an error, not a pass. |
| `--stream` | Show live progress even when the output is not a terminal. With `--json`, the report stays the JSON document. |
| `--no-stream` | Plain instant lines. This wins over `--stream` and `STAYAWAKE_STREAM`. |
| `--pager` | Page the report through `$PAGER` (default `less -R`). Off by default. |
| `--no-advisories` | Omit the dependency CVE section. Advisories never change the verdict, so this only quiets the output. |
| `-x`, `--external` | **Opt-in; the only flag that leaves the offline sandbox.** Also runs *installed* external auditors (`osv-scanner`, …) and folds their vulnerabilities into the advisory tier — such a tool may send your dependency list to its own servers. Absent tools are skipped; the verdict never changes. |
| `--deep` | **Opt-in, npm only:** also examine the contents of installed npm packages. Reading every dependency file adds roughly 10–60s on a large `node_modules`; the run stays offline and deterministic. |
| `--history` | Also read what the repository still **stores** — other branches, tags, earlier commits, every stash entry and what each of its checkouts holds. A file cleaned from your folder is still there and one command away (`git show`, `git clone --branch`). A payload it still stores is shown under its own heading, **Stored in history**, and as `stored_payload` in `--json`; it never changes the verdict, because nothing stored there runs on clone or on build. Slow: it reads every stored version, not the current one. |
| `--base COMMIT` | Mark each finding the repository already holds at `COMMIT`, such as a pull request's base branch. See [Findings already in the base](#findings-already-in-the-base). |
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

## Findings already in the base

`saw scan --base COMMIT` tells the findings a change brought apart from the ones it found waiting.
Each finding the repository already holds at `COMMIT` gets a line under it, `already in the base`
with the commit's short id, and `in_base: true` in `--json`; every other finding has
`in_base: false`, and each target's result names the commit as `base`. A finding in a commit is
in the base when that commit is part of the base's history; a finding in a file is in the base
when the base commit holds the same finding in the same file. The verdict, the findings and how
each is graded do not change, so a gate decides for itself what to do with each one.

Dependency advisories carry no `in_base`. When `COMMIT` cannot be read in a target, saw says so
once on stderr and marks no finding there. A remote target is a shallow clone, so its base is read
only when `COMMIT` is among the commits fetched.

```bash
saw scan --base origin/main --json .     # a pull request's checkout, against its base branch
```

On a terminal, a long sweep streams each target as it completes. A large sweep keeps the terminal to
a bounded dashboard and moves per-finding evidence into a written report, whose path is printed on
stderr — nothing is lost to scrollback, and you are never dropped into a pager. See
[the report a long scan writes for you](sinks.md#the-report-a-long-scan-writes-for-you) for where
that file lands and how long it survives.
