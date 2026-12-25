---
description: Every setting saw reads from its configuration files, with defaults and the command-line flag each one mirrors.
---

# Configuration

The file is optional. Local scanning does not need it — pass paths on the command line, or stand in a
repository. Every CLI flag mentioned here is described in the [CLI reference](cli/index.md).

## The scanner (`config/security.yml`)

Targets (local globs and GitHub users/orgs), scan `settings` and the allowlist. The signature database
ships inside the package.

saw uses the config you name with `-c`, or the one you installed its hooks with
(`saw hook install -c`). Keep the installed one outside the repositories it judges: a repository that
holds it is judged with saw's own settings, and saw says so.

saw refuses a config you name with `-c` when it holds a key saw does not know, such as a misspelled one or
one in the wrong place, and names the key. If the config you installed the hooks with holds one, the hooks
name it at every check and use the rest of the config.

Every `settings` key is optional, and the CLI equivalent wins when both are given:

| Key | Default | Effect |
| --- | --- | --- |
| `exclude_dirs` | `.git`, `node_modules`, `.next`, `dist`, `build`, `.venv` | Directories never traversed. Keep the list minimal. |
| `keep_dirs` | *(empty)* | Directories a fix never removes, each written relative to the repository root (`data`, `dist/assets`). A path outside the repository is ignored. `exclude_dirs` does not decide this. |
| `max_file_bytes` | `2000000` | Size up to which a file is read in one piece. A larger text file is still read in full for the content checks. |
| `remote_clone_depth` | `50` | Clone depth for `--remote` targets. |
| `scan_build_outputs` | `false` | Also examine `dist`/`build`/`out`/`.next`. Noisier by design; heuristic findings only. |
| `deep` | `false` | As `saw scan --deep`. |
| `dependency_advisories` | `true` | The offline CVE-advisory section. Advisories never affect the verdict. |
| `external_audit` | `false` | As `saw scan -x`. **The one setting that leaves the offline sandbox.** |
| `require_db` | `false` | As `saw scan --require-db`. |
| `jobs` | auto | Worker count; an int, or `auto`. An unparseable value falls back to automatic rather than failing the scan. `-j` wins. |
| `parallel_min_files` | `256` | File count below which a single target is scanned sequentially. |
| `reports_dir` | — | Where a report bundle is written. Setting it **is** the opt-in — no `-d` needed. Precedence: `-d` → `STAYAWAKE_REPORTS_DIR` → this. With none of the three set, a scan writes nothing. |
| `signatures_path` | packaged | Path to a custom signature database, a relative one read from the config's own folder. Every signature in it states its `confidence`, and may give `shown_as`, the words saw shows for what it finds. |

Booleans are parsed strictly, so `external_audit: "false"` reads as false rather than being coerced
true — a security-sensitive setting can never be switched on by quoting.

Each `allowlist` entry **must name a `signature`**, optionally narrowed by `path_glob`; `saw scan
--json` gives each finding's `signature` and `evidence`. A bare `path_glob` is ignored, so it cannot
blanket-suppress whatever lands on that path next:

```yaml
allowlist:
  - signature: fake-font-fa-solid-400
    path_glob: "tests/**"
```

An entry may also give `evidence`, the finding's evidence exactly as the report prints it, so it
accepts that one finding and nothing else on the same path. Use it to accept a program you set up
yourself for a repository's git settings, such as a filter:

```yaml
allowlist:
  - signature: git-exec-suspicious
    path_glob: ".git/config"
    evidence: "filter.git-crypt.smudge = git-crypt smudge"
```

Such an entry accepts the setting, not what a script it names contains later; a script that turns
malicious is still reported as an infection.

An entry may name a `commit` in place of `path_glob`, so it accepts that signature's finding in that
one commit and nowhere else. Give the commit's full id, as `saw scan --json` prints it in the
finding's `commit_sha`; a shortened id is refused. Use it to accept a merge commit of your own that
you have reviewed:

```yaml
allowlist:
  - signature: evil-merge
    commit: "0123456789abcdef0123456789abcdef01234567"
```

An entry gives either `path_glob` or `commit`, never both. saw refuses a config whose allowlist
breaks either rule.

An entry may give a `reason`, any words of yours, which the report shows beside what the entry
accepts:

```yaml
allowlist:
  - signature: evil-merge
    commit: "0123456789abcdef0123456789abcdef01234567"
    reason: "Conflict resolved by hand, reviewed on 2 March"
```

An entry with any other key, such as a misspelled `commit`, accepts nothing, and the report names
the key to correct.

An accepted finding stays in the report, in a list of its own, and does not count in the verdict. A
scan of a whole folder or repository also names the entries that matched nothing there. See
[`saw scan`](cli/scan.md).

The allowlist is yours, not the scanned repository's — see [trust
model](../explanation/trust-model.md).

## Reports

saw writes no report into your repository, and nothing is committed back. `saw scan` renders
to the terminal; durable output is one opt-in output per flag — see
[report sinks](cli/sinks.md).

## Run history

Each `saw scan` and `saw audit` you type adds a line to `~/.local/state/saw/history.jsonl`, or
to `saw/history.jsonl` in `$XDG_STATE_HOME` when that is set. The line gives when it ran, the saw
version, the command, the names of the options you gave, how many targets it covered, its verdict
and how long it took. It holds no path and no option value. The file keeps the newest runs, and only
your user can read it. Set `SAW_NO_HISTORY=1` to add nothing.
