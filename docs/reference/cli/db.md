---
description: saw db — manage the offline advisory database of malicious packages and CVEs that a scan consults.
---

# `saw db`

Manage the [offline advisory database](../advisory-db.md).

```text
saw db update [-e ECO ...] [--cache-dir DIR] [--json] [--no-stream]
saw db status [--cache-dir DIR] [--require-snapshot DIGEST] [--max-age-days N] [--json] [--no-stream]
```

| Option | Description |
| --- | --- |
| `-e`, `--ecosystem ECO` | Limit the refresh to an ecosystem (repeatable); default: all supported. |
| `--cache-dir DIR` | Cache location (default: `~/.cache/saw/advisories`). |
| `--require-snapshot DIGEST` | `status` fails unless the snapshot equals `DIGEST` — pin it for reproducible CI. |
| `--max-age-days N` | `status` fails if the corpus is older than `N` days. Unknown age counts as stale. |
| `--json` | `update` prints what it did, ecosystem by ecosystem, and `status` prints the database's health, each as one JSON object for a program to read. |

A database saved by an older saw can still report an advisory its publisher withdrew. A scan says
so, and so does `saw db status`; `saw db update` rebuilds the database. MAL-2026-5187 is not
reported from it, and every other known-malicious package in it still is.

After an update, [`saw hook`](hook.md) and the pre-push check read again what they had already
checked, so a newly listed package is reported the next time it is pushed or checked out.
