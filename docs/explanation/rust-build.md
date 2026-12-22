---
description: What changes when saw runs as one Rust program — what it now checks, what it now keeps quiet, and what stays the same.
---

# What changes with the Rust build

`saw` is now one Rust program. You install it the same way, run the same commands and read the same
reports. This page lists what you will notice.

## Installing

`pip install stayawakebot` installs a ready-built `saw` on macOS (Apple silicon and Intel), Linux
(x86_64 and aarch64) and Windows (x86_64). Anywhere else, pip builds it from source, which needs
[Rust](https://rustup.rs) 1.99 or newer.

## What saw now checks

- **A pull, checkout or clone that lands on a commit already holding a payload is reported,** even
  when the payload was there before the files you just changed.
- **Everything a repository commits is checked, wherever it sits.** That includes committed `dist/`,
  `build/`, `.next/` and `node_modules/` folders — a bundled program that runs for everyone who uses
  the repository, for example. Build output git ignores is still left out: it never leaves your
  machine.
- **`saw scan --history` reports a payload committed on any branch,** not only the one checked out.
- **A squash merge is checked** for what it brings into your working folder.

## What saw now keeps quiet

When another program clones or pulls with no terminal attached — a package manager updating its
lists, for example — saw still checks it and records the result, and stays quiet unless it finds
something.

## `saw fix`

`saw fix` judges the branch a fix pull request targets, together with your working folder, and its
report names the branch it judged.

## What stays the same

Every command, option and report. A scanned repository's own settings still never decide what saw
does to it. Your settings and allowlist come from your own configuration only.

To check that saw is ready on this machine, run `saw doctor`.
