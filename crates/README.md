# The Rust workspace

saw is being rebuilt here as one Rust program. The rules for the rebuild (what may change, the
branches, the merges) are in the `rust-rebuild` skill. This page covers the workspace itself.

## Crates and layers

| Layer | Crate | Holds |
| --- | --- | --- |
| 0 | `saw-data` | The data the programs carry: the signature database, the host and git tables, the MCP server's text, the gate workflow saw writes, and the character tables |
| 1 | `saw-utils` | Pure helpers every crate shares: character and number rules, text encodings, the CSV, JSON, JSON-with-comments and YAML readers and writer, the pattern engine, and the narrow ZIP archive reader |
| 2 | `saw-model` | The shared vocabulary: requests, subjects, findings, verdicts, judgements |
| 2 | `saw-ui` | The terminal toolkit: icons, palette, paint, rules, wrapping, paragraphs and lists, the live output a run shows while it works (the typewriter, the spinner, the sweep board), and the paging decisions |
| 3 | `saw-platform` | Everything asked of the operating system, and the only `unsafe` code |
| 4 | `saw-git` | Everything asked of git: running it, reading repositories, their history and settings, and judging what a merge brought in |
| 5 | `saw-detect` | Matching content against the signatures |
| 6 | `saw-engine` | The engine every command shares |
| 7 | `saw-domains`, `saw-act`, `saw-present` | Domain judges; carrying out a judgement; rendering it |
| 8 | `saw-cli` | The programs: `saw` (with `saw mcp`) and the git stand-in `saw-git-standin` |

A crate depends only on crates of a lower layer. `layers.toml` is the source; a new crate is placed
there before it is used.

## The one engine

Every command reaches its verdict through the same five parts of `saw-engine`, in this order:

| Part | Does |
| --- | --- |
| Policy | Resolves the configuration, signatures, allowlist and reading settings a run judges under. Every command takes its policy from here, never from the content it judges. |
| Planner | Turns a request into the subjects to examine. A narrowed request is declared as narrowed, and never produces a clean result. Being built. |
| Examiner | Reads each subject and runs the matchers over it, keeping what it found and recording what it could not read. |
| Judge | Turns what the examination found into a verdict. The allowlist is applied here and nowhere else, and what was not covered travels with the verdict. |
| Ledger | Records what has been judged clean, and under which policy, for a later run to read only what is new. |

The layers above use the engine and never repeat it. A command in `saw-domains`, `saw-act` or
`saw-cli` asks the engine and acts on its judgement; it never examines or judges on its own.
`saw-present` shows a judgement and never makes one. A command that needs something the engine
does not offer gets it added to the engine, for every command.

## Where each capability lives

Running an external program, starting a program through saw's runner, running git, reaching the
network, building a regular expression and loading the signatures each have one home, named in
`layers.toml`. Code anywhere else may not use them.

Commands and renderers reach detection only through the engine, and renderers never judge:
`layers.toml` names the crates each crate may never depend on.

## Outside crates

`dependencies.toml` is the record of the outside crates saw may use, the features and versions
each is fixed to, the licences allowed, and every crate the lock files hold. Each crate either names
the milestone where it is reviewed for replacement or is kept with the measured reason written
beside it. The count only
goes down: adding a crate needs the maintainer's approval first, and a crate that leaves the lock
leaves the record.

## Changes that carry extra obligations

`saw-detect`, `saw-engine`, `saw-domains` and `saw-act` are the detection and remediation code.
They carry the same obligations as the Python security subtree: agree the approach with the
maintainer before opening the pull request. The slice plan the maintainer agreed is that agreement
for the work it names. A question the plan does not settle goes back to the maintainer before code
is written for it.

## Building

```sh
cargo build --workspace                                                # this machine
cargo build --workspace --release --target x86_64-unknown-linux-musl   # static Linux, x86_64
cargo build --workspace --release --target aarch64-unknown-linux-musl  # static Linux, arm64
cargo build --workspace --release --target x86_64-pc-windows-gnullvm   # Windows, x86_64
cargo build --workspace --release --target aarch64-pc-windows-gnullvm  # Windows, arm64
```

Add a target once with `rustup target add <target>`. Linux builds need nothing beyond the Rust
toolchain. Windows builds need [llvm-mingw](https://github.com/mstorsjo/llvm-mingw) with its `bin`
folder on `PATH`. A Windows binary needs only what Windows 10 and later provide.

## The release

The release exists only as the git tag; no manifest or source file carries it. A release build
passes it in from the tag it is built at:

```sh
SAW_RELEASE="$(git describe --tags --exact-match | sed 's/^v//')" cargo build --workspace --release
```

A build without `SAW_RELEASE` reports `0+unknown`, as the Python package does from a source tree.

## Checks

The Python test suite enforces the workspace rules, the same way it enforces the rules of the
Python code:

| Test | Holds |
| --- | --- |
| `tests/test_rust_workspace.py` | Layers, the dependency record and its count, licences, no C, `unsafe` only in the platform crate, no version in any manifest |
| `tests/test_rust_source_homes.py` | Each confined capability used only in its home |
| `tests/test_rust_boundaries.py` | No crate depends on a crate its boundary forbids |
| `tests/test_rust_release.py` | The release comes only from the build, and `saw --version` has the Python `saw`'s form |
| `tests/test_rust_locked_crates_advisories.py` | No locked crate has a known advisory (run `saw db update -e cargo` first) |

```sh
python -m unittest discover -s tests -p "test_rust_*.py"
```

Every check is also tested against a copy that breaks it.

The data and documentation checks of the Python suite (signatures, wording, operator docs) keep
running unchanged.

## Comparing with main

```sh
python -m tests.parity                 # main at the pinned commit against this checkout
python -m tests.parity --actual main   # main against itself
```

The harness scans the same corpus with both and reports each scan variant as the same or
different, naming the target and matcher of each difference. `tests/parity/main.pin` names the
commit of `main` it compares with; the weekly sync moves it to `main`'s tip. Main's answers are
kept in `~/.cache/saw-parity`, or in `SAW_PARITY_CACHE`.
