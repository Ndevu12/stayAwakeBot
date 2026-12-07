#!/usr/bin/env python3
"""Each finding in a repository says when what it matched went in, from the repository's history."""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from stayawake.lib.git.allowlist import GitRefused
from stayawake.lib.git.went_in import QUESTIONS_AT_MOST, SECONDS_AT_MOST, History


def date_findings(findings, repo: Path) -> str | None:
    """Set `went_in` on each finding. Takes the findings and the repository folder they were read
    from. A finding in a commit gets that commit; a finding on one line of one file, the last commit
    that wrote the line; any other, the last commit that changed a file it reads. Returns a note
    when findings were left undated for a reason the reader should know, otherwise None."""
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
        return f"Findings have no date: dating them failed ({type(error).__name__})."
    if history.unasked:
        return (f"{history.unasked} finding(s) have no date: saw asks git at most {QUESTIONS_AT_MOST} "
                f"questions, within {SECONDS_AT_MOST}s, to date findings.")
    if any(f.went_in is None and not f.commit_sha for f in findings) and history.shallow:
        return "Findings in files have no date: the clone is shallow, so its history is incomplete."
    return None


def _went_in(history: History, finding):
    if finding.commit_sha:
        return history.of_commit(finding.commit_sha)
    reads = [finding.path, *finding.related_paths, *finding.payload_paths, *finding.also_reads]
    if len(set(reads)) == 1 and finding.line is not None:
        return history.of_line(finding.path, finding.line)
    return history.of_files(reads)
