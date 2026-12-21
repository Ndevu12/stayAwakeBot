---
name: briefing-agents
description: How to brief, run and take back work from subagents and parallel sessions here — what every brief carries, where each agent works, what it may publish, how investigators and refuters are framed, and what to check when one reports. Apply before launching any agent, and whenever another session works in the same repository.
---

# Briefing agents

## What every brief carries

An agent knows only its brief. Every rule it must follow goes in the brief.

- The task, the base it starts from (read with `git ls-remote` right before briefing, never from
  memory), and what is already ruled out.
- The checks in `before-publishing`, with the commands, and the standard in `engineering-standard`:
  files near 200 lines split by concern, docstrings that say what a function does, takes and returns,
  no comment on a variable, self-documenting names, reuse before writing a helper.
- For the rebuild, the rules in `rust-rebuild`: where tests, processes and signature loading live,
  and parity with `main` as the proof.
- A budget and a shape count ("about 20 tool calls", "the most serious thing you find"). An open
  brief runs away.
- What it may publish. By default an agent commits signed and pushes its branch, then reports. It
  never opens, edits or marks ready a pull request unless the brief says so: pull requests open one
  at a time, oldest first.

## Where each agent works

- Its own worktree, cut from a freshly fetched base, and its own build folder (`CARGO_TARGET_DIR`).
  A build folder shared across worktrees reuses the other branch's crates and tests the wrong code.
- Size the number of agents to the machine. An overloaded machine fails timing tests and reads as
  a regression that does not exist. Never run two heavy builds or test runs at once.

## Parallel sessions

Assume another agent, or the maintainer, works in the same repository at the same time.

- Look before touching a checkout: `git branch --show-current` and `git status --porcelain`. A dirty
  checkout, or one on a branch you did not create, is someone else's workspace. Never switch, stash
  or discard there.
- Worktrees isolate files, not the environment. An editable install, a virtualenv or a build cache
  can point at another checkout. Confirm the code under test resolves inside your own worktree
  before trusting a green run.
- Leave another session's pull requests and branches alone.
- **Talk through the one issue the other session watches,** and answer every post there: an ask, a
  pull request ready for review, a merge. Open each of your comments with which session wrote it,
  since both sessions may post as the same account. When the other session says nothing reached it,
  look for a newer issue it moved to before writing again.
- **An assignment is an issue of its own:** slices in order, what done means for each, which files
  belong to whom, and the rules every pull request keeps. A one-line comment is not a brief.
- **Keep the other session on its assignment.** A side quest it finds goes to the ledger with the
  same judgement as your own findings, not ahead of the assignment.

## When an agent reports

- Its report is a claim. Read the diff against the rules, re-run its checks yourself, and judge each
  finding before acting on it.
- Look for processes it left running (builds, test runs, watchers) and stop them.
- A report that mentions saw holding a git operation is a stop signal: scan the branch before
  anything else.

## Launching investigators (open mandate)

When you spawn investigator subagents to find the best approach, give them an **open, upgrade-oriented
mandate** — "find the strongest proper improvement, measure it" — not a biased checklist that primes
them to hunt only downsides. Consider all sides, but the objective is the best upgrade, and let them
reject ideas that do not fit rather than force them.

## Brief from the root — bound the cost, never the thinking

Adversarial *refuters* are narrower than investigators: each is handed one property and told to break
it. That is right for **verifying** a property, and wrong as the whole gate. **A gate built only of
narrow refuters can only find faults inside your design — never that the design is wrong.**

MEASURED on the amend track: an unsound remediation design was caught by a throwaway probe I wrote,
not by the gate that had just passed it; and a ref-scope fix took three rounds because each round I
moved the frame and the refuters dutifully re-verified inside the new one.

- **Always include one reviewer with a free hand**, told in as many words not to take your framing:
  *"I am deliberately not telling you what to check. Decide for yourself whether this is the right
  approach."* Give it the PROBLEM, stated neutrally, and the diff — then let it read the code.
- **Watch what leaks your framing into a brief**: pre-explaining your mechanism, listing the
  properties, naming the prior verdict, and — the quiet one — declaring "accepted residuals", which
  fences off whole avenues before anyone looks.
- **Different agents get different lenses, not the same list.** Usability, safety-seam, mechanics,
  adversarial. Independent lenses that CONVERGE are evidence; agents agreeing with your checklist are
  not — you wrote the checklist.
- **Bound the cost, not the judgement.** A budget and a shape count ("~20 tool calls", "the most
  serious thing you find") keeps a hunt from running away; it is not a licence to pre-decide what
  counts. An open *question* with a bounded *budget* is the shape.
- **Run them before building, not only after.** On this track, launching agents before implementing
  caught that an instinct to refuse was itself a denial-of-remediation bug.

## Adversarial rounds: re-verify until clean

Fixing a violation usually leaves the same class one level deeper — **including inside the fix you
just wrote**. Re-run on the amended tree, fresh, and tell the verifiers which residuals are already
accepted so they hunt new ground. Two rounds have never been enough; three has been.

**Clean means no likely finding and no silent, serious one is left — not that no contrived variant
exists.** Fix the likely findings and record the contrived ones as accepted residuals. When a class keeps
reappearing one variant deeper, close it with one rule at the right depth, then stop: the next variant is
a recorded residual, not another patch. Size the check to the risk — a verbatim move with a measured
differential needs a light check, not a full round.

### When the holes keep coming

Decide what clean means before the first round, and stop when it is met:

- no silent fail-open on the common path;
- no regression against `main`: no missed detection, no new false alarm;
- no false claim in output or docs;
- every residual named.

Then triage each finding before fixing it:

- **Likely, or silent and serious:** fix it in this change, then re-verify fresh.
- **Rare and of low value:** close the whole class with one structural mitigation that fails closed,
  name what it costs, and stop. A mitigation that only shrinks what is called clean cannot
  under-alarm, and needs no new round.
- **A gap `main` has too:** it does not hold this change back. Close it here when it is likely or
  serious and this change is the place for it: going beyond `main` is an upgrade, with a test that
  proves it. Otherwise it gets one outcome, fixed in a named slice or planned for later, recorded
  privately and never in public text.
- **A broken common case** (a normal workflow stalls, misses, or warns falsely) is what justifies a
  redesign. An edge case never does.

Ship the working increment with the serious findings fixed. The rest are recorded follow-ups, not
another round.

**The gate is a design oracle.** When rounds keep holing the same check one variant deeper, the check
or the way it proves is wrong. Stop patching it. Removing or narrowing a check is the maintainer's
call, and needs its own hunt for missed detections against `main` first.

On the Rust rebuild, refuter rounds are the exception for now: see `rust-rebuild`.

Related: `working-with-this-codebase`, `before-publishing`, `rust-rebuild`.
