#!/usr/bin/env python3
"""Each finding in a repository says when what it matched went in, from the repository's history."""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from stayawake.lib.git.allowlist import GitRefused
from stayawake.lib.git.went_in import History


def date_findings(findings, repo: Path) -> list[str]:
    """Set `went_in` on each finding. Takes the findings and the repository folder they were read
    from. A finding in a commit gets that commit; a finding whose matched text saw holds, the commit
    that added that text to its file; any other, the last commit that changed a file it reads. Returns a note for each reason findings were left
    undated."""
    history = History(repo)
    try:
        for finding in findings:
            went_in = _went_in(history, finding)
            finding.went_in = asdict(went_in) if went_in is not None else None
    except GitRefused:
        raise
    except Exception as error:  # noqa: BLE001 — a date is never worth a finding or the scan
        for finding in findings:
            finding.went_in = None
        return [f"Findings have no date: dating them failed ({type(error).__name__})."]
    notes = []
    if history.unasked:
        notes.append(f"{history.unasked} finding(s) have no date: there were too many to date in "
                     f"time.")
    if history.unanswered:
        notes.append(f"{history.unanswered} finding(s) have no date: git did not answer.")
    if history.not_asked:
        notes.append(f"{history.not_asked} finding(s) have no date: they are inside .git or their "
                     f"file name cannot be looked up in history.")
    undated = [f for f in findings if f.went_in is None and not f.commit_sha]
    if undated and history.shallow:
        notes.append("Findings in files have no date: the clone is shallow, so its history is "
                     "incomplete.")
    elif history.uncommitted:
        files = sorted(history.uncommitted)
        named = ", ".join(files[:5]) + (f" and {len(files) - 5} more" if len(files) > 5 else "")
        notes.append(f"Findings in files that differ from the last commit or were never committed "
                     f"have no date: {named}.")
    return notes


def _went_in(history: History, finding):
    if finding.commit_sha:
        return history.of_commit(finding.commit_sha)
    reads = [finding.path, *finding.related_paths, *finding.payload_paths, *finding.also_reads]
    if len(set(reads)) == 1 and finding.matched_text:
        return history.of_text(finding.path, finding.matched_text, finding.line)
    return history.of_files(reads)
