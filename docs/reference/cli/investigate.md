---
description: saw investigate — collect a compromised GitHub account's repositories and push logs, analyse them on this machine, and write the incident reports. Full option reference.
---

# `saw investigate`

Investigate a GitHub account a known worm reached. saw copies every repository of the accounts you
name, whole, with each repository's push log, into an evidence folder. It then analyses that folder
on this machine, checking every version of every file each repository stores for a known worm's
payloads and traces, and writes the incident reports. It does not audit dependencies or installed
packages, or run the checks `saw scan` makes of a repository's own git history: run `saw scan` on a
clone for those.

```text
saw investigate (--org NAME | --user NAME | --repo OWNER/NAME)... [-o OUTPUT] [-c FILE]
saw investigate --from EVIDENCE [-o OUTPUT] [-c FILE]
```

| Option | Description |
| --- | --- |
| `--org NAME` | Investigate this GitHub organization. Repeatable. |
| `--user NAME` | Investigate this GitHub user. Repeatable. |
| `--repo OWNER/NAME` | Investigate this repository, alone or beside the accounts named; each repository is collected once, under its owner's folder. Repeatable. For example, `saw investigate --repo your-org/web` investigates only the repositories you suspect first. |
| `--from EVIDENCE` | Analyse an evidence folder collected before, with no network. saw checks the folder against its manifest first, and stops, naming the file, when a file changed, went missing or was added, when the folder holds a link, or when its account folders and the manifest's accounts differ. The accounts are the ones the evidence names. |
| `-o`, `--output OUTPUT` | The folder to write into. Default: a new `~/saw-investigations/<UTC date-time>/`, holding `evidence/` and `report/`, or `report/` alone with `--from`. saw writes `report/`, and `evidence/` when it collects, as new folders: it stops before collecting or writing anything when an entry of either name is already there, or when `report/` would be inside the evidence folder `--from` names. |
| `-c`, `--config FILE` | As for [`saw scan`](scan.md). |

Without `--from`, saw says first that it goes online, then reads GitHub with your GitHub sign-in
([credentials](credentials.md)). saw only reads: it sends none of what it finds anywhere. Collect once,
then run `--from` as often as you like. The check finds the files changed, added or missing since the
manifest was written. To know the evidence is the one collected, compare the evidence manifest SHA-256
saw prints, and records in the reports, with the one the collector shared.

saw prints one line per repository with its state and what to do next, then the full path of the
report folder and of the evidence folder. A user's own forks are investigated with the user's other
repositories. When GitHub cannot list an account's repositories, saw says on that account's line
and in the incident report that it could not be checked, and the evidence folder records it: run
`saw investigate` on that account again.

## The report folder

| File | What it is for | Who it is for |
| --- | --- | --- |
| `incident.md`, `incident.html` | What happened, where it entered, how it spread, each repository's state now, what is at risk, and the clean-up order | whoever leads the response, and the people they report to |
| `cleanup.md` | The clean-up steps in order, repository by repository | whoever cleans the repositories |
| `investigation.json` | Everything the investigation found, as data | tools and scripts |
| `indicators.stix.json`, `indicators.misp.json`, `indicators.csv` | The indicators: file hashes, git blobs, commits and the accounts that pushed a payload, with file names marked as context | a security team or threat-intelligence platform |
| `timeline.csv`, `timeline.jsonl` | Every push in time order, with what it did | whoever reconstructs the incident |
| `redacted/` | The same reports with every account login as `account_1`, `account_2` and so on, including the owner part of each repository name, every commit author as `author_1` and so on, and no account indicators; commit ids and the repository part of each name stay | anyone outside the organization |

A repository is `clean`, `could not be checked`, `needs review`, `residue only`, `compromised history`,
`traces of a known worm at a branch or tag tip` or `infected now`. A tag counts as a branch. A repository
that stores infected content anywhere, under any ref or none, is never `clean`, and a repository is
`clean` only when all of it was read. A repository could not be checked when its evidence is missing or
unreadable, or when part of it could not be read and nothing worse was found: run
`saw investigate --repo OWNER/NAME` again. When part of a repository could not be read and something worse
was found, its line and the incident report give that state and say what could not be read, and no
account is named for bringing a payload into it unless the push log shows what could not be read came
after that push.

An account is named for bringing a payload only when the push log shows how the payload reached every
branch, tag, pull request and other ref that holds it. When it does not, or when the first push that holds
it could not be fully read, or a logged push started from a commit holding it before any logged push
brought it, or the payload was already there when GitHub's push log begins, the incident
report says where it sits and when it was there by, and names no account for it. When any repository
holds such a payload, the first bad change is not named, and the report gives the earliest time the push
log shows infected content. The timeline marks each push that could not be fully read.
