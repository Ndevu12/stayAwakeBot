# Claude Code skills for stayAwakeBot

Portable, repo-committed skills that carry the contribution conventions of this codebase, so any
contributor using Claude Code (on any machine) gets the same discipline. Claude Code auto-discovers
these; you can also invoke one by name.

Each skill is `.claude/skills/<name>/SKILL.md` with YAML frontmatter (`name`, `description`) and a
distilled, actionable body.

## The skills

| Skill | Use it when |
| --- | --- |
| **saw-overview** | Starting any work here — what `saw` is, its verbs, the safety invariants every change must respect, and how saw decides what it removes and what it leaves to the operator. |
| **engineering-standard** | Designing, adding capability, refactoring, or optimizing — SRP, DRY-not-too-DRY, self-documenting names, value-before-coverage, reuse-check + measure-first, right-depth. |
| **working-with-this-codebase** | Every non-trivial task — analyze & align before consequential work, decide-and-recommend (no option menus), what is the maintainer's to decide and what is yours, stay focused, prove don't assert. |
| **shipping-changes** | Committing or opening a PR — feature-branch PRs, keeping a branch current, draft until ready and oldest first, bare `Closes`/`Refs`, what a PR body and commit say, CHANGELOG in-PR, signed commits. |
| **before-publishing** | Immediately before every commit, push and `gh pr create`/`edit`/`ready` — the ordered checks, with the commands and the scripts this skill carries. A publish goes out only when they pass. |
| **briefing-agents** | Launching a subagent, or working beside another session — what every brief carries, where each agent works, what it may publish, framing investigators and refuters, and checking a report. |
| **rust-rebuild** | Any work on the Rust rebuild, or any change on `main` while it is open — what the restructuring may change, the `rebuild/one-engine` branch and its `rebuild/<topic>` branches, the weekly sync from `main`, and the one-time merge gate. |
| **governed-git** | Running git/GitHub operations in a saw-protected repo (as an agent) — let saw check an incoming update first, wait for the verdict, act only on clean, never bypass, and tell the operator. |

## What belongs here, and what does not

These skills state **obligations**: what a change must satisfy, and what a contributor must not do
alone. They deliberately do **not** state **mechanisms**: how a detector decides, which inputs gate
which analysis, where coverage ends, or how a control could be satisfied without doing the work it
protects. That material is maintained privately, because published detection mechanics are an
evasion aid.

**A map of where the tool looks — or does not look — is the same disclosure.** Enumerating the paths
examined, or the surfaces skipped, tells a reader where to hide and tells an operator nothing they
can act on. Public documentation states the **bound** — what a clean result covers and what it does
not — never the locations. The same goes for output, help text and commit messages.

**Operator documentation never mentions exit codes.** Process status is a CI implementation detail.
Operators read the verdict on the report. There is no exit-codes page; do not recreate it.

Apply that test to every edit. "A detection change must be proven byte-identical before it ships" is
an obligation and belongs here. Naming the specific inputs a detector keys on is a mechanism and does
not — even when it would make the guidance more useful. If a skill feels thin because the useful
specifics are missing, that is the rule working, not a defect to fix.

## Maintaining

Keep skills **durable and distilled** — principles and workflow, not task or status logs. When a
convention changes, update the skill in the same PR that changes the code (like the CHANGELOG). New
durable knowledge → extend an existing skill before adding a new one.
