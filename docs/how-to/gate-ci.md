---
description: Stop an infected change from merging: install the SAW Guard CI gate across one repository or a whole fleet, and prove it is enforced.
---

# Gate CI

Stop an infected change from merging. For one repository step by step, see [gate a
repository](../tutorial/gate-a-repo.md); this is the operational view. Flags: [CLI
reference](../reference/cli/guard.md).

## Across a fleet

```bash
saw guard check --org your-org -f
saw guard setup --org your-org
saw guard drift --org your-org
```

`check` fails if any repository lacks a required gate, `setup` clones each repository and opens a
gate PR, and `drift` files or closes one drift issue for each repository behind its pin.

`setup` installs the gate where there is none and otherwise bumps only the pinned action reference,
leaving the rest of the workflow untouched. It never pushes to a default branch, and it fails closed
if it cannot resolve the release to a SHA — offline, pass `--ref <sha|tag>`.

## Detection only

The installed gate opens a rolling fix PR on an infected verdict and stays **red until that PR is
merged**, so the check never passes on an unreviewed change. To detect without remediating, drop the
action's `remediate:` input and give the job read-only permissions — see the hand-written workflow in
the [project README](https://github.com/Ndevu12/stayAwakeBot#the-workflow-by-hand), which also lists the action's other
inputs. To run the scanner straight from this repository rather than from PyPI, reference the in-repo
composite instead — `uses: Ndevu12/stayAwakeBot/.github/actions/worm-scan@<SHA>`; both forms run the
same logic.

## In any other CI

`saw scan` is the whole contract — no flag, no parsing:

```bash
pip install stayawakebot && saw scan
```

or with no Python at all:

```bash
docker run --rm -v "$PWD:/repo:ro" ghcr.io/ndevu12/stayawakebot saw scan /repo
```

The last line of the report is the verdict. Upload findings to code scanning with `--sarif`, and
pass `--require-db` when the job must not lose advisory coverage silently.

### Stop only what a pull request brings

A payload that is already in your default branch makes every later pull request fail, even one that
did not bring it. `--base` says which findings the change brings:

```bash
saw scan . --base refs/remotes/origin/main --json > report.json
```

A finding with `"pre_existing": false` is brought by the change, unless it holds
`"outside_checked_out_history": true`: its commit is on another branch, in neither the base nor the
checkout, and no pull request removes it. Fail the check for a result with an
`error`, or with no `commit` in `base`, too. The verdict stays that of the whole repository. See [what a change brings](../reference/cli/scan.md#what-a-change-brings).

## Prove the gate is enforced

A gate that neither branch protection nor a ruleset **requires** is decoration. `saw guard check` checks the
requirement, not just the file; `saw audit --repo owner/name -f` reports it alongside the rest of a
repository's posture.
