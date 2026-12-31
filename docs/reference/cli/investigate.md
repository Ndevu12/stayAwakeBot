---
description: saw investigate — collect a compromised GitHub account's repositories and push logs, analyse them on this machine, and write the incident reports. Full option reference.
---

# `saw investigate`

Investigate a GitHub account a known worm reached. saw copies every repository of the accounts you
name, whole, with each repository's push log, into an evidence folder. It then analyses that folder
on this machine through the same checks `saw scan` runs, and writes the incident reports.

```text
saw investigate (--org NAME | --user NAME | --repo OWNER/NAME)... [-o OUTPUT] [-c FILE]
saw investigate --from EVIDENCE [-o OUTPUT] [-c FILE]
```

| Option | Description |
| --- | --- |
| `--org NAME` | Investigate this GitHub organization. Repeatable. |
| `--user NAME` | Investigate this GitHub user. Repeatable. |
| `--repo OWNER/NAME` | Investigate this repository, alone or beside the accounts named; each repository is collected once, under its owner's folder. Repeatable. For example, `saw investigate --repo your-org/web` investigates only the repositories you suspect first. |
| `--from EVIDENCE` | Analyse an evidence folder collected before, with no network. saw checks every file against the folder's manifest first, and stops, naming the file, when one changed, went missing or was added. The accounts are the ones the evidence names. |
| `-o`, `--output OUTPUT` | The folder to write into. Default: a new `~/saw-investigations/<UTC date-time>/` holding `evidence/` and `report/`; with `--from`, `report/` beside the evidence folder. |
| `-c`, `--config FILE` | As for [`saw scan`](scan.md). |

Without `--from`, saw says first that it goes online, then reads GitHub with your GitHub sign-in
([credentials](credentials.md)). saw only reads: it sends none of what it finds anywhere. Collect once,
then run `--from` as often as you like; the evidence stays as GitHub served it.

saw prints one line per repository with its state and what to do next, then the full path of the
report folder and of the evidence folder.

## The report folder

| File | What it is for | Who it is for |
| --- | --- | --- |
| `incident.md`, `incident.html` | What happened, where it entered, how it spread, each repository's state now, what is at risk, and the clean-up order | whoever leads the response, and the people they report to |
| `cleanup.md` | The clean-up steps in order, repository by repository | whoever cleans the repositories |
| `investigation.json` | Everything the investigation found, as data | tools and scripts |
| `indicators.stix.json`, `indicators.misp.json`, `indicators.csv` | The indicators: file hashes, git blobs, commits, accounts and file names | a security team or threat-intelligence platform |
| `timeline.csv`, `timeline.jsonl` | Every push in time order, with what it did | whoever reconstructs the incident |
| `redacted/` | The same reports with account logins and commit authors left out | anyone outside the organization |

A repository is `clean`, `needs review`, `residue only`, `compromised history`, `traces of a known worm
at a branch tip` or `infected now`. When part of a repository's history could not be checked, the
incident report says so.
