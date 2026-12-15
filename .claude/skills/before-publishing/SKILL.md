---
name: before-publishing
description: The checks to run, in order, immediately before every git commit, git push, gh pr create, gh pr edit and gh pr ready in this repository, on any branch and by any agent. A publish goes out only when every check passes. Load it at each of those moments.
---

# Before publishing

Run these in order before each commit, push, and pull-request create, edit or ready. Each step
passes or stops the publish. Chain the publish on the checks with `&&`: a failing result that is
printed and then ignored is a violation, not a warning.

## 1. Where you are

- `git branch --show-current` names your own branch: never `main`, never `rebuild/one-engine`, never
  a branch whose pull request has merged.
- `git status --porcelain` holds only your own changes. A checkout on a branch you did not create is
  another session's: never switch, stash or clean it. Work in your own worktree.

## 2. The pull request and its base, read now

State read earlier in the session is a belief. Read it again at each publish.

- `gh pr view <n> --json state,isDraft,mergedAt` immediately before the commit, the push, and any
  status you report. A merged pull request's branch takes no more commits: new work starts a new
  branch from the current base.
- `git ls-remote origin refs/heads/<base>`, then `git merge-base --is-ancestor <that sha> HEAD`. The
  rebuild base moves within minutes. A branch that is behind is brought up by merging its base into
  it, then the tests the new base touches run again, and the scan runs again.
- Before `gh pr create`, check your own open pull requests: the ones whose branches you pushed.
  Sessions can share one GitHub account, and `--author @me` lists theirs too. Finish the oldest
  first: checks passed, text checked, marked ready. A slice ready earlier waits on a pushed branch
  with no pull request, unless the maintainer asks for it now.
- Before starting an issue, look for an open pull request or a branch pushed today that already
  covers it. Another agent may be on it.
- Before writing code in `saw-detect`, `saw-engine`, `saw-domains` or `saw-act`, name each question
  the change answers that the agreed slice plan does not. Each one goes to the maintainer before the
  code is written (`crates/README.md`). The checker cannot see this one.

## 3. The text

```sh
git diff origin/<base> > change.diff
python3 .claude/skills/before-publishing/doc_rules_check.py change.diff --commit message.txt --pr body.md
python3 .claude/skills/before-publishing/wording_check.py change.diff
```

- It must print `0 problem(s)`. The checker is a net, not the judge: read every doc line you added,
  every sentence of the body and of every commit message on the branch, and cut anything that says
  how saw decides, why, a gap in what it reads, or a limit someone could tune against.
- Doc comment: one line saying what the item does. No source line numbers, versions or file
  citations, and no retelling of another program's source.
- Rust names and doc comments say what the code does, never named or documented after Python's
  behaviour, and carry no Takes/Returns lists.
- Commit message: a title, plus at most one short sentence. Pull requests merge with merge commits,
  so every commit message on the branch lands on the base.
- Pull request body: two or three one-sentence paragraphs (what changed, what the reader sees, what
  proves it), then a bare `Refs` or `Closes` line. No headings, lists, thresholds, counts, file or
  function names, and no mention of a private tracker.
- No assistant attribution anywhere. `grep -E 'Co-Authored-By|Claude-Session|Generated with|claude.ai/code|Made with Cursor|🤖'`
  over the message and the body finds nothing.
- `python3 .claude/skills/before-publishing/wording_check.py change.diff`, then the same on the
  body and on each commit message. Each must print `0 break a rule`.

## 4. The tests

- `.claude/skills/before-publishing/run_tests.sh tests.<module> ...` with the new test file and the
  fast tests of each module the change touches. It refuses to run the whole suite: CI runs that.
- Rust: `cargo test -p <crate>` for each crate you changed, and
  `cargo check --target x86_64-pc-windows-gnullvm` when the change reaches paths, processes or
  files. One build folder (`CARGO_TARGET_DIR`) per worktree.
- A green run on one machine is not proof for another system. CI is the Linux and Windows evidence.

## 5. The scan

- `saw scan "$PWD" --json --no-advisories > scan.json`. Read the result, then push: never in the
  same command.
- The branch adds no finding its base does not already have. A test input that looks like a
  fingerprint is built at runtime through `tests/support` (`samples.joined`), never written literally.
- A finding on a legitimate commit stays a finding. Never add it to the allowlist.

## 6. The commit, the push and the pull request

- `git commit -S`. Commits are signed before they are pushed. A pull request is never opened with
  unsigned commits for someone else to sign.
- A merge commit carries only what git produced and the conflict resolutions. Any other edit is its
  own commit.
- Never force-push a shared branch. Replacing your own pushed branch is
  `--force-with-lease=<branch>:<sha>`, after a history scan.
- `gh pr create --draft`, with labels in the same command, then confirm them with
  `gh pr view <n> --json labels`.
- `gh pr ready` is a manual step, taken once the checks that exercise the change have passed: CI for
  code, the local checks above for a change no CI job reads. A CI watcher only reports. Stop it
  before pushing to its pull request, and start a new one pinned to the new head.

Related: `shipping-changes`, `rust-rebuild`, `briefing-agents`.
