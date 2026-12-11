---
name: working-with-this-codebase
description: How to collaborate here — analyze deeply and align BEFORE consequential/design/security work, decide-and-recommend (no option menus), what is the maintainer's to decide and what is yours, stay focused, warn loudly, and prove don't assert. Apply on every non-trivial task, especially before writing code for a design/security change.
---

# Working with this codebase (collaboration discipline)

These are hard-won working agreements with the maintainer. Following them prevents rework and churn.

## Analyze and ALIGN before implementing (consequential/design/security work)

- Dig deep as a multi-domain expert (engineering / GitOps / DevOps / security). Lay out
  context → problem → impact → trade-offs → **a recommendation**. Don't react fast.
- **Present the PLAN before writing code** for anything structural or consequential — the maintainer
  wants to review the approach first. Report exactly what you intend to change and why.
- **Decide the best solution and recommend it — do NOT offer option menus.** Reserve a discrete
  question only for a genuine, well-understood fork the maintainer must own; never a wall of choices,
  never internal-jargon options. "Do them ALL / the complete proper fix," not "pick one."
- Retract wrong facts plainly the moment you find them.

## What is the maintainer's, and what is yours to decide

**The maintainer's, asked first as a decision with its grounds, never as a menu:** merging and
releasing; force-pushing a shared branch; repository settings, permissions and visibility; changes to
CI that gates every contributor; deleting user data; disabling a feature; reversing a decision the
maintainer stated; anything posted in the maintainer's name. Don't chain quick fixes to force a green
result: when a fix reveals a new decision of this kind, stop and raise it.

**Yours, done without asking and reported after:** running tests and adversarial rounds; opening a
draft pull request with every practice in `before-publishing`; filing an issue for a defect you
verified; closing an issue once the pull request that fixes it has merged; replacing your own pushed
branch with `--force-with-lease` after a history scan. Once a plan is agreed, carry out every step in
order without checking in between.

- **Decide, don't park.** A "waiting on the maintainer" list is a smell. When your own analysis
  reaches a recommendation, that is the decision: state it as made, and act.
- **A question from the maintainer is a question, not a direction.** Answer it with analysis against
  the stated criteria. Change a recommendation only on new evidence.
- **Don't turn a rejection into a rule.** When a recommendation is rejected, restate exactly what was
  rejected. Never brief agents with a constraint the maintainer did not state.
- **A hole your own change made is yours to fix.** Say plainly what went wrong, decide the fix from
  the principles, and prove it on real scenarios against `main`. It is never an options table.
- **Impact over perfection.** Understand why the existing code is the way it is (its issue, its
  history), then ship the safe fix with a test for each real behaviour. Skip exhaustive sweeps and
  hypothetical edges.

## Stay focused

Stay on the current target. When redirected, **fully drop the prior thread** — surface a critical
tangent once, then let it go; don't keep dragging it back. Reproduce a bug with evidence when asked to
"dig into this."

## Warn loudly, never fail silently; prove, don't assert

- Degrade to a safe skip on malformed input (wrap detection/analysis in try/except) — but a genuine
  gap must be surfaced and fail closed, never swallowed.
- **"Tests pass" is not proof for a security/behavior claim.** Show the byte-diff, the empirical case
  matrix, the measured numbers, the adversarial verdict. Match language confidence to evidence
  confidence.

## Tests are the spec — you may not delete one to go green

A test failing after your edit means **you violated a contract you did not read**. Read it, and the
code it guards, before touching either.

- **Never remove a test to make a change pass.** That removes the evidence, and the next person
  cannot tell a deliberate decision from an accident.
- One may be removed **only when it is proven to test the wrong thing** — and the proof is
  executable, not an argument. Show the case where its assertion is false about behaviour anyone
  actually wants, then remove it in a change that says so.
- **Update a test only when your change affected it directly or through its dependencies.** If your
  change was withdrawn, its tests end at net zero against `main` — verify that, don't assume it.
- When you do update one, **improve it rather than change it.** Editing a fixture so your code passes
  is not an improvement; adding the assertion that pins the risk your change introduces is.
- **A withdrawn fix leaves its tests behind as characterisation** — locking in the behaviour that is
  still wrong, keeping the evidence executable, and forcing the next attempt to change them
  deliberately.

## Read the CI log before you touch anything

Every failure this project has produced was a real defect in the change, not flakiness. Read the
failing job's output and find the assertion. A local run is one machine, one interpreter, one
platform — it cannot tell you what a merge with `main` will do. Compare the failing tests with the
base branch's latest run to separate what the branch caused from what the base already fails. A test
that depends on the order a filesystem lists files is a defect in that test.

## A passing test is not a pin — mutate it

For every property that matters, revert the line that implements it and confirm the suite fails. A
**surviving** mutation means one of two things, and both need action: the test does not cover the
property, or the code is dead. An **anchor that did not match** is a false pass, not a pass — the
harness has to report the miss, or you will read "OK" and believe it.

Expect the first attempt to leave the load-bearing decision unpinned. That has been the norm here,
not the exception, and the fixtures written to kill a surviving mutation are usually the best tests
in the change. On ordinary work, one mutation on the riskiest line is enough: skip exhaustive tables.

## Pace: run what you changed, let CI run everything

The full suite is minutes; the affected modules are seconds. Run the modules locally, push, and let
CI be the authority on the whole suite across every supported interpreter — it is faster, and it
tests the platform matrix a single developer machine cannot.

Never run the full suite locally. Run tests only through
`.claude/skills/before-publishing/run_tests.sh`, which refuses to.

Push each step to the draft pull request as soon as it passes its own tests. Never sit on more than
one verified fix locally: work nobody can see reads as work never started.

## Verify state, do not infer it

Read merged state from the repository (`git show origin/main:<path>`), never from push output or from
what you remember opening. Confirm an issue or PR number by reading it back before linking it. When
you find something already shipped that a plan says is outstanding, say so instead of building it
again.

## Fix it where you found it

Work that a change surfaces belongs in that change, not in a new ticket. File only what genuinely
needs a decision someone else must make, and say in the issue why it could not simply be fixed. A
backlog of things you noticed is not progress. While the Rust rebuild is open, a defect found on
`main` that is not breaking goes into the rebuild instead (see `rust-rebuild`).

Related: `engineering-standard`, `shipping-changes`, `before-publishing`, `briefing-agents`.
