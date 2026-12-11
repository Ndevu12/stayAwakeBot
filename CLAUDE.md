# CLAUDE.md — stayAwakeBot / `saw`

Guidance for Claude Code (and any AI agent) working in this repository. This file is the always-on
summary; the detail lives in **`.claude/skills/`** (auto-discovered, portable) and `docs/`. Read the
relevant skill before non-trivial work.

## What this is

`saw` (package `stayawake`) is an **offline-first supply-chain worm scanner + sentinel** — detect,
report, remediate (PR-only), prevent, plus dependency-CVE auditing and local hygiene. Start with the
**`saw-overview`** skill and `docs/reference/cli/index.md`.

## Always-on rules (the ones that cost the most when missed)

1. **Zero downgrade in the scanner.** A missed detection is worse than a slow scan. Detection changes
   and perf/refactor work must be **byte-identical in findings** — prove it, don't assert it — and
   detectors are **tightened, never downgraded**. A downgrade is measured on the verdict and on what
   gets removed, against `main`. → `saw-overview` "How saw decides what to remove".
2. **Analyze & ALIGN before consequential/design/security work.** Present the plan first; decide and
   recommend — **no option menus**. Ask before decisive/outward actions. Prove, don't assert. Stay
   focused. → `working-with-this-codebase`.
3. **Feature-branch PRs only — never push `main`.** Branch off a fresh base and keep it current by
   merging the base in; draft until the checks that exercise it pass; finish the oldest PR first; bare `Closes #NNNN`
   (`Refs` into a non-default branch); CHANGELOG `[Unreleased]` in the same PR; signed commits; no
   `--admin`; merging/releasing are the maintainer's. Run `before-publishing` before every commit,
   push and PR. → `shipping-changes`, `before-publishing`.
4. **Changes under `src/stayawake/bots/security/**` carry additional required checks and review
   obligations.** Agree the approach with the maintainer **before** opening the PR. On the Rust
   rebuild the same holds for `crates/saw-detect`, `crates/saw-engine`, `crates/saw-domains` and
   `crates/saw-act`, and the slice plan the maintainer agreed is that agreement for the work it names.
5. **Adversarially verify security-critical changes and gate the push** — parallel refuters, with the
   lens matched to the risk, re-verified until clean. On the Rust rebuild, refuter rounds are the
   exception for now: parity with `main` is the proof. → `briefing-agents`, `rust-rebuild`.
6. **Respect the layers.** Rust: a crate depends only on lower layers (`crates/layers.toml`), each
   capability has one home, and every command reaches its verdict through the one engine (Policy,
   Planner, Examiner, Judge, Ledger) and never examines or judges on its own → `crates/README.md`,
   enforced by `tests/test_rust_workspace.py`, `test_rust_source_homes.py` and
   `test_rust_boundaries.py`. Python on `main`: `utils→lib→core→bots→cli` (import down-only; inject
   callables up), enforced by `test_layering`.
7. **Offline & trust model:** accurate with zero flags; only `-x/--external` leaves the sandbox; the
   allowlist is operator-owned and never taken from a scanned repo; fail closed. → `saw-overview`.
8. **Value before coverage — triage before building, don't sweat the small stuff; measure/profile
   before optimizing; reuse before building; right depth, no bandaids; self-documenting names.** →
   `engineering-standard`.
9. **Operator documentation never mentions exit codes.** No exit-codes page, no Exit tables, no
   process-status numbers. Operators read the verdict. → `saw-overview`, `shipping-changes`.
10. **Tell the user what they deserve to know.** User-facing text states the verdict, what it covers,
   whether it is safe to act and the command to run — never how saw decides, a map of where it looks,
   or commentary on the tool. Tone and brevity work may reword it, never drop it. → `saw-overview`.
11. **saw is being rebuilt in Rust on `rebuild/one-engine`.** `main` is patched only for a breaking
   issue; every other fix goes into the rebuild. Rebuild work uses `rebuild/<topic>` branches into
   `rebuild/one-engine`, `main` is merged into it weekly, and it merges into `main` once, at the
   merge gate. → `rust-rebuild`.

## Skills index

`saw-overview` · `engineering-standard` · `working-with-this-codebase` · `shipping-changes` ·
`before-publishing` · `briefing-agents` · `rust-rebuild` · `governed-git` — see
`.claude/skills/README.md`, which also states the rule these follow: **skills publish obligations,
never detection mechanisms.**

## Tests

Stdlib `unittest`. CI runs the whole suite (`python -m unittest discover -s tests`); locally, run only
the modules a change touches, through `.claude/skills/before-publishing/run_tests.sh`. The suite is the
ratchet — it stays green (only mechanical mock repoints when code moves). `test_layering` enforces the architecture;
`test_redos_safety` bounds every regex.
