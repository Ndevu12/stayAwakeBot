---
name: shipping-changes
description: The contribution workflow — feature-branch PRs (never push main), keeping a branch current, draft until ready and oldest first, bare Closes or Refs issue links, what a PR body and commit message say, CHANGELOG in the same PR, signed commits, the shape of a release PR, and gh-CLI style. Apply whenever committing or opening a PR; run `before-publishing` at each publish.
---

# Shipping changes (contribution workflow)

## Branch & PR

- **Never push to `main`.** Every change goes through a feature-branch PR. **Verify the branch before
  every commit.** Branch off a **freshly fetched** base.
- **Keep a pushed branch current by merging its base into it**, as a signed merge commit that carries
  only what git produced and the conflict resolutions. Rewriting a pushed branch (rebase, then
  force-push) is for your own branch only, with `--force-with-lease`, after a history scan.
- **Link issues with a BARE keyword** on its own line in the PR body (not prose). `Closes #NNNN` only
  works into the default branch. Into `rebuild/one-engine` or a maintenance branch, write `Refs #NNNN`
  and close the issue yourself once the PR merges, with a comment naming it. No AI-assistant footer or
  co-author trailer.
- **Merge PRs one at a time, oldest-first, and WAIT for the maintainer's GitHub review-approval.**
  Never `--admin`-merge past the CODEOWNERS gate. Merging is the maintainer's call, not yours.
- **Signed commits are required** (repo-local SSH signing). A local `%G?` may show `N` — fine. A PR is
  never opened with unsigned commits for someone else to sign.
- **Draft until ready.** Open every PR as a draft at the first coherent commit, and keep pushing to
  it. Mark it ready by hand once the checks that exercise the change pass. A CI watcher reports; it
  never marks ready.
- **Finish the oldest PR before opening another.** CI green, text checked, marked ready, then the
  next. Work that is ready earlier waits on a pushed branch. Before starting an issue, check that no
  open PR or branch pushed today already covers it.

## What a pull request body says

**Short, and about what was done — never how.** A reviewer needs the defect, the change, and what
proves it. They do not need the approach, the algorithm, the thresholds, the corpus, or a narrative
of the rounds it took. That belongs in the private tracker, where reasoning about how a check decides
is allowed to live.

The same holds for the commit message and the issue title. A public body that explains the method is
both longer than anyone reads and a disclosure — it hands someone tuning against the tool the part
they cannot get by running it.

**The shape: two or three one-sentence paragraphs** (what changed, what the reader sees, what proves
it), then the bare `Refs` or `Closes` line. No headings, lists, thresholds or counts. If it needs
headings for the method, the method is in the wrong repository.

**A commit message is a title, plus at most one short sentence.** PRs merge with merge commits, so
every commit message on the branch lands on the base and stays there.

**Public text never carries** a real organisation, user or repository name in an example (use
`your-org`, `your-user`), a personal email address (commits use the account's GitHub noreply
address), or the name of a worm or campaign ("a known worm"). Never mention the private tracker.

## Every user-facing change

- **Update `CHANGELOG.md` `[Unreleased]` in the SAME PR** — don't let it drift.
- Update the relevant `docs/` (reference/cli/index.md / how-to/ / etc.).
- **Never mention exit codes in operator documentation.** No exit-codes page, no Exit tables, no
  process-status numbers, no `echo $?`. Describe the **verdict** (clean, infected, unknown,
  rotation unsafe, in place). CI still gates on process status; that contract is code and skills,
  not a user-facing page. New changelog entries follow the same rule.

**What an entry may say.** An entry describes what someone *using* the release observes: new or
changed behaviour, flags, compatibility, and fixes they would notice. It does **not** describe
internal implementation — module layout, refactors, detector or rule internals, thresholds, the
inputs an analysis keys on, coverage gaps, or release-pipeline mechanics. **A change with no
user-visible effect gets no entry at all**, which is the common case for a refactor or a pin bump.

For a **security** entry, state that the fix shipped and what it means for the reader — never the
mechanism, and never the weakness it closed. A changelog is read by everyone, including someone
looking for a way past the scanner, and it is permanent and shipped inside the sdist.

This is the same obligations-not-mechanisms rule the skills follow (see
`.claude/skills/README.md`). The changelog is the highest-volume public surface in the repo — it
grows with every PR — so it is where the rule matters most and slips most easily.

## Changes under the security subtree

Changes beneath the security bot carry **additional required checks and review obligations** beyond
the ordinary PR flow, and the maintainer owns them. Raise the change and agree the approach **before**
opening the PR rather than discovering the requirements from a red check.

## Releases

**Releases are the maintainer's, not yours.** Don't cut, tag, or publish one; don't add automation
that force-pushes consumer-pinned refs or bumps versions without review. Prefer SHA-pinning.

The version exists **only as the git tag** — never add one to the source tree. Preparing the release
PR is the whole of a contributor's part in it, and it carries exactly three things:

1. Both scanner pins moved to the **same** reviewed SHA — never the commit being released.
2. `[Unreleased]` cut into `## [X.Y.Z] - <date>`, compare links repointed. A tag whose section was
   never cut is refused at release time.
3. The container base digest refreshed, and **the vulnerability gate re-run against the rebuilt
   image before anything is tagged** — the pin is fixed, the advisory feed is not, so an image that
   passed last month can block the publish today.

**A published release is immutable.** A step that fails after the tag exists cannot be repaired by
re-running it, and the version number is spent. Anything checkable before the tag must be checked
before the tag.

## Traps that fail a build after the review looks fine

- **The pins are the releaser's to move, not yours.** A change to the detection engine trips the
  freshness gate; the answer is the **deferral label**, not a bump. Bumping them in an ordinary PR
  moves a consumer-facing pin outside the release meant to own it, and two PRs doing it conflict on
  the same line. They move once, in the release PR — already written under *Releases* below.
- **Renaming a documentation heading breaks every link to it**, and the docs build is strict — a
  dangling anchor fails it. Re-sweep for the old anchor across docs, source and tests *after* the
  rename, not before.
- **A test that fakes the running platform for a whole command run** reaches libraries that key
  their own behaviour off it, and then fails for a reason of its own making. Assert the rule, not
  the platform.
- **A pull request is tested merged with `main`.** A registry that is complete on your branch can be
  incomplete against a probe someone else added while you worked. Merge the base in before assuming a failure
  is spurious.

## gh-CLI & flags

Descriptive kebab long names + single-letter shorts; drop a word that collides with a command
(`--audit-external` → `--external`). Use `gh` for all GitHub operations. Use judgment + memory; don't
ask questions you can settle from the repo.

Related: `before-publishing`, `working-with-this-codebase`, `engineering-standard`, `rust-rebuild`.
