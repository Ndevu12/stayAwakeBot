# Contributing to StayAwakeBot

Thanks for helping! StayAwakeBot is a distributable toolkit of **bots** (uptime +
security sentinels) over a shared `core`, packaged with `pyproject.toml`.

## Setup
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .
python -m unittest discover -s tests      # all tests must pass
```

**Python versions** — we support every maintained (non-EOL) CPython minor with real-world
deployment: currently **3.11–3.14**, tested in CI on each (the `ci.yml` matrix). The policy:
drop a version the release *after* it reaches upstream end-of-life, and add a new minor once it
ships — so the matrix evolves on its own. The packaged **floor** is `requires-python` in
`pyproject.toml`; keep the classifiers and the CI matrix in sync with it. The CI/dev toolchain
default lives in one place, [`.python-version`](.python-version) (read by `actions/setup-python`) —
bump it there, not in workflow files. (The `worm-scan` action stays pinned explicitly so it
remains self-contained for repos that adopt the gate.) The user-facing version requirement
lives in [`docs/tutorial/first-scan.md`](docs/tutorial/first-scan.md).

## Updating the container's dependencies

The container installs from `requirements.lock`, with hashes, rather than resolving dependencies at
build time. That keeps the image reproducible and means a poisoned release of a dependency cannot
enter it — pip refuses anything whose SHA-256 does not match.

`pyproject.toml` stays the source of truth and its dependencies stay unpinned: they are a contract
with people who `pip install stayawakebot`, and pinning there would force versions on them. The lock
applies to the image only.

After changing a dependency in `pyproject.toml`, regenerate the lock in the same PR:

```bash
pip install pip-tools
pip-compile pyproject.toml --generate-hashes --strip-extras -o requirements.lock
```

Commit the result. The diff shows exactly which versions moved, which is the point.

## How the code is laid out

`saw` is one Rust program built from the workspace under `crates/`. Each crate has one layer, and a
crate depends only on crates in lower layers. `crates/layers.toml` holds the layers and the one
place each capability may be used, and a test enforces both.

| Layer | Crates | What they hold |
|---|---|---|
| 0 | `saw-utils` | text, encodings and patterns every crate shares |
| 1 | `saw-model`, `saw-ui` | the documents saw writes, and terminal output |
| 2 | `saw-platform` | the operating system: files, programs, the network, the sandbox |
| 3 | `saw-git` | every git command saw runs, and governed git |
| 4 | `saw-detect` | the signatures and the checks that read content |
| 5 | `saw-engine` | one engine: policy, planning, reading, judging and the records of what was judged |
| 6 | `saw-domains`, `saw-act`, `saw-present` | the machine checks, the fixes, and the reports |
| 7 | `saw-cli` | the commands, and the programs `saw`, `saw-git-standin` and `saw-mcp` |

Every command runs on the same engine, so a change to what saw reads or judges is made once, in
`saw-engine` or `saw-detect`, and reaches every command. A crate's tests live in its own `tests/`
folder and use its public interface. Run one crate's tests with `cargo test -p <crate>`.

## Running the tests

```
python -m unittest discover -s tests
```

A few tests read the real machine. They substitute most of what they exercise, but not all of it,
so a finding that exists on your computer and not on a clean CI runner makes them fail locally
while the same commit is green in CI. Those assertions carry a notice saying so, appended to the
usual failure text.

Before treating one as a regression, run the same test against `origin/main` in a throwaway
worktree and compare:

```
git worktree add -q --detach /tmp/mainwt origin/main
cd /tmp/mainwt && PYTHONPATH=src python -m unittest <the failing test>
git worktree remove --force /tmp/mainwt && git worktree prune
```

If it fails there too, it belongs to your machine, not to your change.

## Pull requests
- Keep commits focused; describe **what** changed (not internal roadmap phases).
- Run the suite locally; the **SAW Guard** CI gate must pass (it blocks any infected/evil-merge change).
- For security-sensitive changes, see [`docs/how-to/harden-a-repo.md`](docs/how-to/harden-a-repo.md).
- Add a `CHANGELOG.md` `[Unreleased]` entry in the same PR for any user-visible change — see below.

## Changelog entries

`CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). An entry describes
what someone **using** the release observes: new or changed behaviour, flags, compatibility, and
fixes they would notice.

An entry does **not** describe internal implementation — module layout, refactors, detector or rule
internals, thresholds, the inputs an analysis keys on, coverage gaps, or release-pipeline mechanics.
**A change with no user-visible effect gets no entry**, which is the normal outcome for a refactor.

For a **security** entry, say that the fix shipped and what it means for the reader — not the
mechanism, and not the weakness it closed. This file is public, permanent, and ships inside the
source distribution, so it is read by everyone including someone looking for a way past the scanner.

If an entry cannot be written without internal detail, that is the signal the change is not
user-visible and needs no entry.

## Comments and docstrings

Document the interface, not the implementation.

- **Docstrings are wanted.** A module says what it is responsible for; a function says what it does,
  what it takes and what it returns — enough for someone to use it without reading the body.
- **Do not narrate internals.** How something decides, what it keys on, the tuning behind a
  threshold, a measured false-positive rate, an evasion it resists, a coverage residual — none of
  that belongs in the source. This package ships its own source: every comment reaches the sdist and
  the wheel, and every docstring is readable at runtime through `help()`. Detection detail published
  there is detection detail handed to whoever is trying to get past it.
- **Never comment a variable or a constant.** If a name needs a sentence, the name is wrong.
- **Long rationale goes in the commit message**, which is where a reader looks for *why this
  changed*. The code is where they look for *what it does now*.

Because of that last point, keep `git blame` useful: a commit that only moves prose around is listed
in [`.git-blame-ignore-revs`](.git-blame-ignore-revs) so it does not stand between a line and the
commit that actually decided it. Run `git config blame.ignoreRevsFile .git-blame-ignore-revs` once
per clone.
