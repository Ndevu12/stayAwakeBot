---
name: saw-overview
description: Read first when working on StayAwakeBot / the `saw` CLI. What the tool is, its command surface, the safety invariants every change must respect (scan is read-only; fix is PR-only; heuristics are never auto-fixed; offline by default; fail closed), and how saw decides what it removes on its own and what it leaves to the operator.
---

# saw / StayAwakeBot — overview & safety invariants

`saw` (package `stayawake`) is a distributable **supply-chain worm scanner + sentinel**: it detects,
reports, remediates, and *prevents* self-propagating package worms, plus does dependency-CVE auditing
and local hygiene. `docs/reference/cli/index.md` is the authoritative command reference; this skill is the mental model.

## Non-negotiable safety invariants

These are obligations on every change. The reasoning behind each, and the detection mechanisms they
constrain, are maintained privately — if a change appears to require breaking one, raise it with the
maintainer rather than working around it.

- **Offline and fully accurate by ZERO flags.** A default `saw scan` needs no network and no config.
  The *only* thing that leaves the sandbox is `-x/--external` (spawns installed auditors). Never add a
  runtime dependency or a network call to the default path; vendor comparators instead.
- **The allowlist is operator-owned, never target-owned.** Suppressions come from ONE operator-chosen
  config per run — `saw` never takes suppression input from the repository it is scanning. Allowlist
  rules must be signature-scoped.
- **`scan` is read-only; `fix` writes only what this repository owns; `harden` writes only
  the host.** `scan`'s exit code *is* the verdict (0 clean / 1 infected / 2 errored-fail-closed),
  unconditionally — a CI gate just reads it. `saw fix` prepares a local branch and only publishes
  with `--pr`. On a confirmed infection it also removes the installed tree, generated build outputs,
  and lockfile in that repository. Remediation NEVER lives in `scan`. `saw harden` creates host
  denials and never removes a project's tree. CI still gates on process status; that mapping
  lives here and in the code, **never in operator documentation**.
- **Heuristic/SUSPECT findings are never auto-fixed**, and a compromised *host* is never
  "auto-cleaned".
- **saw never runs commands or repository code in the operator's folder** — not through a runner,
  not through a stand-in. Work on an update happens in saw's own copy, and saw's own writers carry
  the checked result into the folder.
- **Fail closed.** A target that could not be fully scanned (unreadable file, failed clone, malformed
  config) must never read as clean — the run fails. Warn loudly; never fail silently.
- **Nothing saw leaves in a scanned tree is trusted unless it is proven.** A scan never skips saw's
  own folder. A file there reads as saw's own only when the operator's state or the repository's
  history proves it, never because of what the repository says about it; anything unproven is graded
  on its evidence. What saw keeps, it removes once the reason for keeping it is met.
- **Operator documentation never mentions exit codes.** No `docs/reference/exit-codes.md`, no Exit
  tables, no `0`/`1`/`2`/`3` as command results, no `echo $?`. Operators read the **verdict** on the
  report. Do not put process-status numbers in `docs/`, `README.md`, `SUPPORT.md`, or a new
  changelog entry. Historical changelog sections already shipped may keep their wording.

## Command surface (see docs/reference/cli/index.md for detail)

`scan` (read-only hunt) · `fix` (PR-only remediation; on confirmed infection also removes the
installed tree in this repository; `fix amend` is a subverb of `fix` — it replaces past
commits the payload has already propagated into and force-updates those branches; the replaced
commit keeps its original message; it is not a merge-specific command, it does not open a
pull request, and it does not take `--branch`; if a remote branch cannot be read, nothing is
force-updated) · `discard` · `audit` (+ `--verify` content-scans a non-repo
suspect dir; + credential/dependency hygiene) · `harden` (puts saw's controls in place on this
machine; never a project's tree) · `db` (offline advisory corpus) · `guard`
(install/verify the CI gate) · `search` · `intro` · `doctor` · `completion`.

Scan scope is **local by default** (given paths / configured globs / current repo); `--remote`
(or `--user`/`--org`) switches to GitHub repos. One scope per run. The scan CLI is repo-oriented
(0 repos → fail closed). A large scan shows the summary table and writes the full report, printing
its path; a smaller one prints every finding. The commands that remove a compromised dependency are given once per run: last on the
terminal, at the top of the written report, and in a fix PR's body. The pager is opt-in (`--pager`),
never default.

Related: `engineering-standard`, `working-with-this-codebase`, `shipping-changes`.

## The direction: reporting → acting

`saw` is being standardised from a tool that **reports** into one that **acts**. The complaint it
answers is that it flags things for a human to review and solves nothing. Judge every proposal by
whether it moves off that: **prefer doing the thing over instructing the user to do it, and one line
of output over a runbook.** Good antivirus acts and says one sentence.

The direction does not loosen anything below — it is why those rules exist. A tool that only reports
can afford a loose verdict; one that acts turns every false positive into damage.

**What acting may touch:** only what can be PROVEN derivable, and only after what cannot be is
preserved. **`saw` removes; it does not rebuild** — a rebuild re-runs the delivery path. **Capture
comes before anything destructive**, and a control that merely makes something fail is destruction by
another route, bound by the same rule. **Every action is gated on a confirmed finding.**

## How saw decides what to remove

These are settled decisions. A change that would move any of them is the maintainer's call, made
before the code, never a side effect of fixing something else.

- **Evidence removes on its own.** A file carrying its own confirmed finding is removed without
  asking, whether or not anyone is at the terminal. That is the floor every change keeps.
- **What provably arrived with the malware goes with it**, even when it looks legitimate on its own.
- **Arrival alone is the operator's decision.** A file whose only link to the malware is that it
  arrived at the same time is never deleted without a person:
  - Where saw can ask (an attended terminal, one local repository), it asks once per delivery: remove
    them all, choose which, or keep. Enter keeps, and keep is final.
  - Where nobody can be asked, nothing is deleted on that link alone. The files are named as the
    operator's decision, the run is never reported clean or complete, and it gives the command that
    asks.
- **An answer only adds remediation.** What saw does on an operator's answer is checked like any other
  removal, and no answer lowers what saw already proved.
- **Confidence is declared, never inferred.** Every signature states its confidence.
- **No downgrade, measured on the outcome.** Lowering a signature's confidence, or any change after
  which a file is reported where it used to be removed, is a downgrade. It is compared against `main`
  on the verdict and on what gets removed, not only on which findings fire. It needs the maintainer's
  agreement and a missed-detection hunt in the same pass.

## Boundaries that settle questions before you reason about them

Each of these was crossed in real work, and each crossing changed what a user was told.

- **Silence is not a clean result — on every axis.** A check that could not run, a platform with no
  implementation, a file that could not be read, a process the kernel would not describe: each
  returns what a clean host returns. Say which one it was. A run that could not establish its answer
  never reports a clean result.
- **A verdict that fires on an ordinary host is a defect, not caution.** It teaches operators to
  ignore the one code that matters, which protects the real findings underneath. Narrow it to the
  case that is actually a hole, measure that it does not fire on a healthy machine, and measure that
  nothing it removed before stops being removed.
- **`saw` reports on the host, never on itself.** No internal vocabulary reaches an operator. What
  they read is a condition of their machine and what to do about it — never that the tool may have
  failed its own checks.
- **Tell the user what they deserve to know — no more, no less.** Every line an operator reads
  answers where they stand and what to do: the verdict, what it covers for them, whether it is safe
  to act, and the command to run. A rewrite for tone or brevity may reword such a line; it may not
  drop it, soften a verdict, or let a target that could not be scanned read as clean. Scope is said
  in the user's terms ("this repository, not this machine"). It never adds how saw decides, a map of
  where it looks, or commentary on the tool. Promotional copy kept elsewhere follows its own rules
  and never flows into the tool's own text.
- **Say "sign in to GitHub so saw can …" and name the command.** Operator text never says
  "credential", "token" or "scope".
- **`saw` may say what its own actions will destroy. It may not say what you can restore.** Advice
  to back up or preserve costs nothing; enumerating or auditing recovery tooling is someone else's
  capability, and out of scope.
- **`audit` audits and reports.** Nothing in that path may signal, stop or end a process. Acting is a
  different command's job, and it is gated on capture existing first.
- **Escalate on corroboration, never on the trigger.** A condition a feature exists to provide is not
  evidence of abuse of it, and two indicators one action creates are one act observed twice. This
  governs raising a grade; a missing corroboration is never a reason to lower one that ships.

