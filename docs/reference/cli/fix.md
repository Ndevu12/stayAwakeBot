---
description: saw fix — clean detected findings on a branch and publish them only as a pull request. Full option reference.
---

# `saw fix`

Clean detected findings **on a branch**. By default `fix` prepares `security/auto-clean` locally and
stops — no push, no PR, no network — for you to review. On a confirmed infection it also clears
the checkout you are standing in: the files it confirms, the installed tree, generated build
outputs, and the lockfile (the lockfile is kept on CI). In a file of your own, only the payload goes and the lines
you wrote stay. A merge finding that is still live in the
working tree is restored there; the merge commit is left in history. A merge commit that carries a
known payload reads infected until `saw fix amend` takes it out of history; for such a merge alone,
`saw fix` changes nothing in your checkout. `--pr` pushes and opens or
updates one rolling PR per repository. Bare `saw fix` publishes nothing.

**Those removals happen in your working tree, as the run happens.** They are not staged on the
branch and they do not wait for a pull request: the files are gone from the checkout you are
standing in whether the pull request is merged, closed, or never opened.

**On a confirmed infection everything a package manager put on disk is removed, whole** — every
installed tree in the repository, the dependency caches and resolver files a project uses instead
of one, the lockfiles, and the generated output directories. Whichever package manager the project
uses, and however many, the same holds. Nothing inside any of them is kept. Reinstall and rebuild
to restore them; whatever installed them can install them again.

A package manager's own directory keeps its patches, plugins and pinned releases, and only what the
resolver writes there is removed. A generated output directory goes whole, including what your
repository commits inside it: nothing reads those directories, so nothing in one can be called
clean. Name it under `keep_dirs` to keep it.

**A known-malicious package your project declares stays declared unless you say otherwise.** On a
terminal, `saw fix` names each one and the `package.json` files that declare it, and asks: `yes`
removes it from your checkout and from the branch it prepares, Enter keeps it, since your code may
rely on it. Without a terminal it is never removed: it is named with the command to remove it, and
your checkout is not called clean while it is still declared.

**The directories a scan leaves out are read too**, at any depth, and what they confirm is
removed. An installed tree is read once the others have confirmed an infection, after it is removed. When part of your checkout cannot
be read, the confirmed files are still removed one by one, but the installed trees are left and
the checkout is not called clean.
When a `.vscode` or `.claude` folder, or a file in one such as `.vscode/tasks.json`, is a link to an
infected file of the repository, that file is repaired and the link stays; the report names the file by its
own path. One that several links lead to, or that your allowlist names by its own path, is named and left to
you with its link. A link to a file outside the repository or one git does not track is removed; the report
names the infected file that is still on your disk, and you delete it when nothing needs it. The report also names
the file when you deleted or replaced its link yourself and your last commit or your staged changes still hold
that link.
When only a link in your checkout leads to an infected file that your default branch stores too, saw names
the file, also once it is gone from your disk, and you remove it from that branch when nothing there needs it.

**What is not this repository's, it does not take.** Anything linked to a location outside the
repository loses the link, and what it points at is left alone. Directories you listed under
`keep_dirs` are never removed, and neither is anything inside them. Write each one relative to the
repository root — `data`, or `dist/assets` for one directory of a generated tree. A name alone
keeps that directory at the root, not every directory sharing the name. A generated tree is cleared
whatever it holds.

**Your uncommitted work is kept.** Once the cleanup is done, what your working tree holds and has
not committed is recorded on a local branch named `saw/uncommitted-…`, as it then stands, under the
`user.name` and `user.email` you set; with none set, it says how to set them and makes no branch. It is
never pushed, and your branch is not touched. What the run removed is not
on it, and neither is a file saw confirmed, nor one holding the same bytes as a file it confirmed;
a file it cleaned in place is saved cleaned. A file your
`.gitignore` covers, or one saw could not read, stays on disk only.

**What it confirmed leaves your staged changes too.** Your staged changes are read as well as the
files on disk, so a staged file you have since changed or deleted is still found. A staged file saw
confirmed goes back to what your current commit holds, or leaves your staged changes when that
commit holds nothing clean there.
A file in the middle of a merge keeps its other versions and stays unresolved, so git will not let
you commit it until you choose one. Everything else you staged is left as it was.

**A suspicious finding is named and left to you.** The run lists the ones on the branch it fixes and
the ones only your checkout has, in a submodule or in a file you have not committed, and says which of
the two has each. Your checkout is called clean only when it has none. Over several repositories, one
with only suspicious findings left is tagged `suspect`.

**Your history is reported on its own.** When the commit you are on, another branch, local or
fetched from origin, or a stash entry still stores what the run removed, or a payload your commit holds that you have since deleted
or changed, on disk or in your staged changes, the run says so and names the remedy: the fix pull request
for a commit the base branch already has, and [`saw fix amend`](amend.md) for your own commits. A
stash entry is named only, because it also holds your own work.

**Files added in the same commit as the malware are yours to decide.** When that commit added
other files with no finding of their own, saw never removes them by itself.

- **On a terminal, for one repository,** `saw fix` asks about them the same way
  [`saw fix amend`](amend.md) does. A file you take out is removed in the branch it prepares, as the
  payload is; your earlier commits keep it until `saw fix amend` rewrites them, and the run says
  where it is still stored. A file you keep is not asked about again. Your answers are kept for
  both commands.
- **With `--ask=jsonl`, for one repository,** a program answers instead of a person. saw writes
  each question as one ask event on stderr and reads one JSON answer from stdin, including when
  those streams are pipes. `--json`, `--no-stream` and `--progress=jsonl` still do what they do;
  a progress line is not an ask event, and `--no-stream` does not turn the
  questions off. `saw capabilities` lists this as `fix.ask.json`, schema `fix-ask` version 1.
- **Anywhere else** — no terminal and no `--ask=jsonl`, CI without `--ask=jsonl`, several
  repositories, `--remote` — the run removes none of them, names them, and is not called done or
  clean. Several repositories and `--remote` are not asked even with `--ask=jsonl`.

**A pull request starts from the branch as GitHub has it now.** `--pr` first fetches the base branch,
the default one or the one you name with `--branch`, using your sign-in. When that fails, the run says
so and is not done: commits pushed since your last fetch are not in it. Check your connection and your
sign-in, then run it again.

**A fix branch left without a pull request is named.** When `--pr` pushed the fix branch but no
pull request could be opened, the run names the branch: it carries the base branch's history, so a
scan keeps reporting what that history holds while the branch exists. When an earlier fix branch
no longer fits the base and the fix goes to a numbered branch instead, the run names the earlier
one. In both cases, once the base branch is clean, remove them with the
[`saw discard --branch --remote`](discard.md) command the run prints.

`fix` cleans your working tree and records that as a new commit. What the repository already
stored stays stored: the payload is still there in the earlier commit, and one `git show` puts it
back on disk. Anyone who cloned or forked the repository still has it too, and nothing you do to
your own copy reaches theirs. Clearing it needs a history rewrite and the hosting provider's
collection — deliberate work, not something `fix` decides for you. Run
[`saw scan --history`](scan.md) to see what is still stored.

[`saw fix amend`](amend.md) is a different act: it amends the infected commits and force-updates
the branches that carried them. Read that page before you run it.

See [the safety envelope](../../explanation/safety-envelope.md) for what `fix` will and will not touch.

```text
saw fix [TARGETS...] [--pr] [--json] [--progress=jsonl] [--ask=jsonl] [-r] [--user U] [--org O] [-p PATH] [-c FILE] [-j N] [--stream] [--no-stream]
```

| Option | Description |
| --- | --- |
| `TARGETS...` / `-p` / `-c` / `-r` / `--user` / `--org` / `-j` / `--no-stream` | As for [`saw scan`](scan.md). A missing *explicit* `--config` path is a clear error, never a crash. |
| `--pr`, `--open-pr` | Also push the branch and open/update one rolling, de-duplicated PR per repository. Needs a credential with repo + PR write; the API is pre-flighted before any push. Not accepted with `amend`. |
| `--json` | Print what each repository's fix came to as JSON on stdout, one record per repository. `remediation` is `pr`, `fork-pr`, `patch`, `issue`, `prepared`, `skipped` or `failed`. `cause` says why it came to less than a pull request, such as `actions-may-not-open-pull-requests`. When nothing could be fixed and a person must review what was found, `cause` is `needs-manual-review` on an `issue`, and `issue-not-filed` when that issue could not be filed. `blocked_by` lists what a person must handle then: `history` for a forged merge commit, which [`saw fix amend`](amend.md) replaces, and `file` for a file to remove or restore by hand. It is empty otherwise. `pull_request` and `url` name the pull request. `branch` and `base` name the clean-up branch and the branch it was made from. `partial` is true when the fix is only part of what was found. `removed` lists what was removed. `uncommitted`, when there was uncommitted work, names the branch that holds it, or why it could not be saved. `history_holds_payload` says whether history still holds what was removed. `needs_review` lists what the report leaves for you to decide. `decisions` lists the choices that were made, in order: the question kind, the path or the package name, and the action. A delivery choice includes the commit and the paths taken out. Progress stays on stderr. Not accepted with `amend`. |
| `--ask=jsonl` | Let a program answer the questions a terminal asks, for one local repository. Each question is one JSON object on stderr, and each answer is one JSON object on stdin. The line is an ask event: `event` is `ask`, with `schema_version` 1 and an `id`. The question sits in `question`, and its `kind` is `delivery` or `package` on `saw fix`; `saw fix amend` also asks `file`. A progress line's `event` is `start`, `step`, `target`, or `done`. Commit and blob ids are full. A delivery answer is `keep`, or `take-out` with `chosen` paths from that question. A package answer is `keep` or `take-out`; a manifest's `proposed` text is included only when saw can rewrite that file exactly, and the file is not written until the answer is `take-out`. A file answer is `remove`, `keep`, `restore` when a clean version was offered, or `supply` with a `path` saw reads. A wrong id, an action that question does not allow, an empty `chosen`, a path that was not offered, or a `supply` path saw cannot read is not an answer: the question is repeated up to three times, then given up. End of input gives up at once. Giving up keeps a file and leaves a delivery or a package unanswered. The question does not contain the file's bytes. Not used for several repositories or `--remote`. |
| `--progress=jsonl` | Progress as one JSON event per line on stderr. The report stays on stdout, and the human progress stays off stderr. See [progress events](index.md#progress-events). Not accepted with `amend`. |
| `amend` | Replace past commits that still carry the payload and force-update each branch they sat on — see [`saw fix amend`](amend.md). Not accepted with `--pr`, `--branch`, `--user` or `--org`. |
