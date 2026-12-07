#!/usr/bin/env python3
"""Mark which of a scan's findings a base commit already holds (`saw scan --base`)."""
from __future__ import annotations

from pathlib import Path

from stayawake.bots.security.models import Finding, ScanResult
from stayawake.bots.security.scanner import scan_target
from stayawake.bots.security.targets.local import LocalRepoTarget
from stayawake.lib.git import blob_copies, query
from stayawake.lib.git.object_id import full_object_id
from stayawake.lib.git.objects import own_view
from stayawake.utils import scratch, textsafe


def resolved_base(repo: str | Path, base: str) -> str | None:
    """Resolve a commit name in a repository through saw's own view of its objects. Takes the
    repository's top and the name. Returns the full commit id, or None when the name does not
    resolve to a commit there or the folder is not the top of a repository."""
    if not base or base.startswith("-"):
        return None
    prefix = own_view(repo, ["rev-parse", "--show-prefix"])
    if prefix is None or prefix.returncode != 0 or (prefix.stdout or "").strip():
        return None
    named = own_view(repo, ["rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"])
    if named is None or named.returncode != 0:
        return None
    return full_object_id((named.stdout or "").strip())


def mark_findings_in_base(result: ScanResult, repo: str | Path, base: str, opts, signatures: dict,
                          allowlist: list) -> bool:
    """Mark each finding of one target as already in the base commit or not. Takes the target's
    result, the repository's top, the base commit's name, and the options, signatures and allowlist
    the target was scanned with. Returns whether the base could be read. A finding in a commit is in
    the base when that commit is the base or one of its ancestors. A finding in a file is in the
    base when the base commit's copy of its files holds the same finding at the same path."""
    commit = resolved_base(repo, base)
    if commit is None:
        return False
    in_files = [finding for finding in result.findings if not finding.commit_sha]
    held = _found_in_base_copies(Path(repo), commit, in_files, opts, signatures, allowlist)
    for finding in result.findings:
        if finding.commit_sha:
            finding.in_base = query.ancestry(repo, finding.commit_sha, commit) is True
        else:
            finding.in_base = _same_finding(finding) in held
    result.base = commit
    return True


def base_not_read_line(base: str, targets: list[str]) -> str:
    """Say that the base could not be read. Takes the base commit's name and the targets it could
    not be read in. Returns the line."""
    named = [textsafe.plain(target) for target in targets]
    where = named[0] if len(named) == 1 else f"{len(named)} targets ({', '.join(named)})"
    return (f"warning: the base `{textsafe.plain(base)}` could not be read in {where}, so no finding "
            "there is marked as already in the base.")


def _same_finding(finding: Finding) -> tuple[str, str]:
    return finding.signature_id, finding.path


def _found_in_base_copies(repo: Path, commit: str, findings: list[Finding], opts, signatures: dict,
                          allowlist: list) -> set[tuple[str, str]]:
    """Scan the base commit's copy of the files the findings name. Takes the repository, the base
    commit, the findings, and the options, signatures and allowlist. Returns each (signature, path)
    the copies hold."""
    names = tuple(dict.fromkeys(name for finding in findings
                                for name in (finding.path, *finding.related_paths, *finding.payload_paths)))
    if not names:
        return set()
    copies = blob_copies.copy_out(repo, commit, names, "the files a finding names, as the base commit holds them")
    found: set[tuple[str, str]] = set()
    try:
        for folder, held in copies.folders:
            with LocalRepoTarget(str(folder), str(folder), opts, include_only=held) as target:
                found |= {_same_finding(finding) for finding in scan_target(target, signatures, allowlist).findings}
    finally:
        for folder, _held in copies.folders:
            scratch.release_path(folder)
    return found
