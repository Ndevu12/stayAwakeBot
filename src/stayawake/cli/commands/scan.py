#!/usr/bin/env python3
"""`saw scan` — hunt supply-chain worms (READ-ONLY). Routes to security.service.scan.

Renders the report to the terminal; its last line is the verdict, and `saw fix` removes what it
finds. Scope is LOCAL by default (given paths / configured globs / every repository under your home folder);
`--remote` (or naming `--user`/`--org`) scans GitHub repos instead. Persisting/alerting is
opt-in: --json, --sarif FILE, -d DIR (redacted), --alert.
"""
from __future__ import annotations

import argparse
import sys

from stayawake.bots.security import service
from stayawake.cli.argtypes import (add_deadline_arg, add_jobs_arg, add_progress_arg, no_stream_requested,
                                     progress_requested)
from stayawake.utils.progress_events import covering, current
from stayawake.cli.helptext import add_command
from stayawake.utils import exitcodes


def register(sub) -> None:
    p = add_command(
        sub, "scan", aliases=["s", "sc"],
        help="hunt supply-chain worms (read-only)",
        description=(
            "Hunt supply-chain worms across repositories or directories. Read-only. The full "
            "report renders to the terminal, and its last line is the verdict; a scan that could "
            "not complete never reports clean. `saw fix` removes what it finds."),
        examples=[
            ("saw scan", "the last line of the report is the verdict"),
            ("saw scan ./svc-a ./svc-b", "specific local paths"),
            ("saw scan src/app/loader.js", "one directory, or one file"),
            ("saw scan --org your-org -j 8", "a whole org, 8 repos at once"),
            ("saw scan --deep", "content-scan installed dependency code"),
        ])
    p.add_argument("paths", nargs="*", metavar="TARGETS",
                   help="local paths — a repository, a directory or a single file; or, with "
                        "--remote, owner/repo slugs. Omit to scan configured targets, else every "
                        "repository under your home folder; `.` is the folder you are in.")
    p.add_argument("-p", "--path", action="append", default=[], dest="extra_paths",
                   metavar="PATH", help="additional target (repeatable)")
    p.add_argument("-c", "--config", default=None,
                   help="config file (default: config/security.yml when present)")
    p.add_argument("-r", "--remote", action="store_true",
                   help="scan GitHub repos instead of local: ad-hoc --user/--org/owner-repo, "
                        "else configured targets, else your own repos")
    p.add_argument("--user", action="append", default=[], metavar="USER",
                   help="scan this GitHub user's repos (repeatable; implies --remote)")
    p.add_argument("--org", action="append", default=[], metavar="ORG",
                   help="scan this GitHub org's repos (repeatable; implies --remote)")
    p.add_argument("--no-advisories", action="store_true", dest="no_advisories",
                   help="suppress the dependency CVE-advisory section. A scan reports malware AND "
                        "known CVEs (from the offline DB) by default; advisories never change the "
                        "verdict, so this only quiets the output.")
    p.add_argument("-x", "--external", action="store_true", dest="external_audit",
                   help="also run INSTALLED external auditors (osv-scanner, …) and fold their vulns "
                        "into the advisory tier. OPT-IN — this leaves the offline sandbox: it spawns "
                        "subprocesses and a tool may send your dependency list to its own servers. "
                        "Absent tools are skipped; never changes the verdict.")
    p.add_argument("--deep", action="store_true", dest="deep",
                   help="also content-scan the CODE of installed npm dependency packages (node_modules), "
                        "not just their entry points, for known loader fingerprints. Catches a payload "
                        "buried in a non-entry file of a vendored package. OPT-IN — it reads every "
                        "dependency source file, so a large node_modules adds 10–60s; FP-safe (confirmed "
                        "fingerprints only, never the heuristics that flag minified code). Without it, "
                        "the scan notes what it skipped.")
    p.add_argument("--history", action="store_true",
                   help="also read what the repository still stores on other branches, tags and "
                        "earlier commits. Reported as coverage; never changes the verdict, "
                        "because nothing stored there runs on clone or on build.")
    p.add_argument("--base", default=None, metavar="COMMIT",
                   help="mark each finding the repository already holds at COMMIT, such as a pull "
                        "request's base branch; never changes the verdict or the findings")
    p.add_argument("--require-db", action="store_true", dest="require_db",
                   help="fail if the advisory DB is absent, was saved by an older saw, or fails "
                        "its integrity check, instead of falling back to the inline malware seed — "
                        "for CI gates that must not silently lose coverage. Default is fail-open "
                        "(degrade to the seed).")
    add_deadline_arg(p, help="stop the scan after SECONDS; the report keeps the targets it finished "
                             "and marks the rest incomplete")
    add_jobs_arg(p, help="scan up to N targets concurrently (a multi-repo sweep). Default AUTO: one "
                         "target runs sequentially, several use one worker per CPU core. Pass a number "
                         "to cap it, `-j 1` to force sequential (reproducible / low-load), or `auto`.")
    p.add_argument("--pager", action="store_true", dest="pager",
                   help="page the report through $PAGER (less); off by default — the report "
                        "prints straight through and a big sweep's full detail goes to a file")
    # Opt-in output surfaces (terminal-first: none of these is on by default).
    p.add_argument("--json", action="store_true",
                   help="emit machine-readable JSON to stdout (full evidence; progress on stderr)")
    add_progress_arg(p)
    p.add_argument("--sarif", default=None, metavar="FILE",
                   help="write a SARIF 2.1.0 report to FILE for code-scanning (evidence redacted)")
    p.add_argument("-d", "--reports-dir", default=None, dest="reports_dir", metavar="DIR",
                   help="also write latest.json + latest.md into DIR (evidence redacted)")
    p.add_argument("--alert", action="store_true",
                   help="push the durable record in-pass: GitHub issue + Slack")
    p.set_defaults(func=run)


def run(a: argparse.Namespace) -> int:
    return covering("scan", progress_requested(a), lambda: _scan(a),
                    unfinished=exitcodes.INCOMPLETE)


def _scan(a: argparse.Namespace) -> int:
    current().start()
    positionals = [*a.paths, *a.extra_paths]
    remote = a.remote or bool(a.user) or bool(a.org)
    if a.history and remote:
        # A remote target is a shallow clone, so its history is truncated by construction. Reading
        # it would answer about the part that was fetched while reading as an answer about the
        # repository — refused rather than half-answered.
        print("error: --history reads a full local repository; a remote target is fetched shallow, "
              "so its history is not there to read. Clone it and scan the clone.", file=sys.stderr)
        return exitcodes.INCOMPLETE
    return service.scan(a.config, remote=remote,
                        paths=None if remote else (positionals or None),
                        slugs=(positionals or None) if remote else None,
                        users=a.user or None, orgs=a.org or None,
                        json_out=a.json, sarif_path=a.sarif, reports_dir=a.reports_dir,
                        alert=a.alert, no_stream=no_stream_requested(a), pager=a.pager,
                        no_advisories=a.no_advisories, external_audit=a.external_audit,
                        deep=a.deep, history=a.history, require_db=a.require_db, jobs=a.jobs,
                        deadline=a.deadline, base=a.base)
