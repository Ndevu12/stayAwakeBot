---
name: rust-rebuild
description: The rules for rebuilding saw as a Rust program — what the restructuring may and may not change, how a finding or fix is handled, how parity is proven, where Rust code and tests live, how the long-lived rebuild branch and its feature branches are cut, how main and the rebuild stay in step, and when the rebuild merges into main. Apply to any work on the rebuild, and to any change on main while the rebuild is open.
---

# The Rust rebuild

`saw` is being rebuilt as one Rust program on a single engine. The rebuild lives on its own branch
until it replaces `main` whole. These rules hold until that merge.

## Restructuring

- **Work only from the plan.** Every change belongs to one item of one milestone of the rebuild
  epic in the maintainer's tracker. Milestones go in order; a change that belongs to no item is not
  made. One pull request carries one item.
- **Promote what is sound, rebuild the rest.** Signature data, fixtures, command-level tests, docs and
  wording carry over as they are. Code is rebuilt in Rust, not translated line by line.
- **Nothing is left behind.** Every behaviour, command, flag, document and practice `main` has
  carries over. A behaviour is dropped only by a maintainer's decision recorded in the plan.
- **Zero downgrade, proven.** The rebuild's findings, verdicts and removals equal `main`'s on the
  shared corpus, byte for byte, except the changes the plan lists. A difference that is not listed is
  a defect, whichever side looks better.
- **Port `main`'s behaviour faithfully,** module by module, into the decided crates, and shape it
  into the one engine as you go. Parity with `main` at command level is the minimum for done.
- **Parity is the floor, never the ceiling.** Where the rebuild finds it necessary to go beyond
  `main` (a finding kept that `main` loses, a check `main` lacks), it upgrades. Each upgrade is a
  difference the plan lists, with a test that shows `main`'s answer beside the better one.
- **Every defect found gets one outcome:** fixed in a named slice, with a test that reproduces it and
  a difference from `main` the plan lists; or planned for after the rebuild. Both are recorded in the
  maintainer's ledger. "Noted for later" is not an outcome.
- **Detection is never traded for speed.** Never recommend an option known to differ from `main`'s
  behaviour, and never "accept now, review later". Pick the exact option, even when it is more work.
- **No Python at runtime.** The shipped tool is Rust. Python stays for development tooling only:
  the parity harness, the wording check, the pin tools, the docs build and the test suite.
- **Depend on as little outside code as possible.** Only crates in the dependency record may be
  used. Every accepted crate has a planned way out and a review milestone. The count of crates in
  the shipped tool only goes down; raising it needs the maintainer's approval and a new entry in the
  record first.
- **The layers hold.** A crate depends only on lower layers in `crates/layers.toml`, and `unsafe`
  code lives only in the platform crate.
- **One engine.** Every command reaches its verdict through `saw-engine`'s Policy, Planner,
  Examiner, Judge and Ledger, and never examines or judges on its own. A command that needs
  something the engine lacks gets it added to the engine, for every command. `crates/README.md`
  describes each part.
- **Decided in planning, executed in implementation.** A design or dependency question met during
  implementation goes back to the plan and the maintainer before code is written for it.

## Proving it, at pace

The rebuild moves fast without downgrading the tool.

- **The proof is a differential test:** the Rust and `main`'s own code answer the same inputs, and
  the answers are compared. Add CI green on every platform, and one mutation on the riskiest line.
- **A rebuild pull request ships when it matches `main` and CI is green.** Parity is shown by the
  shared parity rows or a differential test. Security hardening comes after the rebuild, in its own
  phase.
- **Refuter rounds are the exception on the rebuild.** One runs only when the maintainer asks, or
  when the change makes a trust or removal decision `main` does not make. Then it is one round,
  after the draft pull request is open, on a copy of the built program, while the next slice goes on.
  `CLAUDE.md`'s refuter gate is for security changes on `main`.
- **Every finding is judged before it is fixed.** Ask how likely it is: does a clone or a pull deliver
  it, or does it need someone who can already edit the repository's own settings? Ask how bad a miss
  is: silent, or still reported or refused. Then:
  - a finding this pull request caused is fixed in this pull request;
  - a gap `main` also has is one row in the maintainer's ledger for the security phase, unless it is
    likely, silent and serious;
  - a finding of a different class gets its own pull request, never a growing one.
- **One extra round per class, at most.** When the same check fails one level deeper a second time,
  the way it decides is wrong: make git answer the question, narrow what is allowed, or stop and
  record the rest. Never patch a third variant.
- **Status is reported by milestone:** what moved, what is left, who owns it. Holes closed are not
  progress on the plan.
- **One pull request per slice,** small enough to review: files near 200 lines, split by concern.

## Where Rust code and tests live

Guard tests in `tests/test_rust_*.py` enforce these. Read them before CI does.

- **Tests live in each crate's `tests/` folder** and use the crate's public interface, never
  `#[cfg(test)]` inside `src/`. A test that needs private code means the piece should be injectable.
  Each test builds its own sandbox (`Isolated::new`) directly.
- **One home per capability:** starting a program only in `saw-platform`'s `programs`, signatures
  only through the policy resolver, and the network only in `saw-platform`'s `network`.
- **Reuse before writing:** look in `saw-platform` and `saw-model` for the helper before adding one.
- **Crates only from `crates/dependencies.toml`.**

## Branching

- **`main` is patched only for a breaking issue:** saw stops working, or a release cannot ship. No
  feature ships from `main` until the rebuild is done. Every other fix goes into the rebuild.
- **`rebuild/one-engine` is the rebuild's integration branch.** Treat it like `main`: never push to
  it directly, never force-push it, never rewrite its history.
- **A merge commit holds only git's result and its conflict resolutions.** Touch only the files the
  merge stopped on; any other change the merged code needs goes in the next ordinary commit. saw's
  own scan reports a merge that adds content neither side had.
- **Feature branches are named `rebuild/<topic>`**, cut from a freshly fetched
  `origin/rebuild/one-engine`, and their pull requests target `rebuild/one-engine`. Keep a feature
  branch current by merging `origin/rebuild/one-engine` into it. The maintainer merges with merge
  commits, so every commit on the branch lands on the rebuild line. Link issues with `Refs`, and
  close each one once its pull request merges.
- **A fix on `main` lands on `main` first** and reaches the rebuild through the weekly sync. Where
  the rebuild has already rebuilt that part, the next rebuild pull request for that part carries the
  fix as a reproduction test.
- **Rebuild work never goes to `main` piecemeal.** No cherry-picks, no back-ports of rebuilt parts.

## Merging

- **Weekly sync.** `origin/main` is merged into `rebuild/one-engine` through a pull request from a
  `rebuild/sync-main-<date>` branch, as a merge commit, never a rebase. Conflicts are resolved in
  that pull request and nowhere else; `CHANGELOG.md` keeps both sides.
- **Feature pull requests into the rebuild follow every rule in `shipping-changes`**: signed
  commits, the maintainer's GitHub review approval, merged one at a time and oldest first, no
  `--admin`, a `CHANGELOG.md` `[Unreleased]` entry for a user-visible change, and the wording check.
- **Pre-releases for field testing are the maintainer's**, tagged from `rebuild/one-engine`. Version
  numbers and tags are never proposed by a contributor.
- **The rebuild merges into `main` once, when the merge gate is met:**
  1. every command runs on the new engine;
  2. the corpus is byte-identical with `main` except the listed changes;
  3. every disagreement the plan names between hook, scan, fix and push is gone;
  4. every test passes and every platform builds;
  5. every remaining crate has a written reason.

  That merge is one pull request, and it is the maintainer's call.
