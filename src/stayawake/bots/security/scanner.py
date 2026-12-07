#!/usr/bin/env python3
"""Scan engine: run every matcher over one target and collect findings.

Pure and side-effect-free (no network beyond a target's own clone, never
executes scanned code). One responsibility: target in → ScanResult out.
"""
from __future__ import annotations

from dataclasses import dataclass

import inspect
from pathlib import Path
from fnmatch import fnmatch
from typing import Any

from stayawake.utils import textsafe
from stayawake.bots.security.went_in import date_findings
from stayawake.bots.security.models import (CONFIRMED, HEURISTIC, INFORMATIONAL, RESIDUE,
                                            ROLLBACK_DIR, Finding, ScanResult, Severity,
                                            reported_only)
from stayawake.bots.security import kept_copies
from stayawake.bots.security.matchers import REGISTRY
from stayawake.bots.security.dependencies.installed import stated_at
from stayawake.bots.security.signatures import every_signature
from stayawake.lib import git as gitutil
from stayawake.lib.git.object_id import full_object_id
from stayawake.lib.git.run import one_pass, stalls_recorded


def _grade(confidence) -> str:
    """Return the grade a stated confidence gives a finding. Takes the confidence. Returns it when it
    is heuristic, residue or informational, else confirmed."""
    return confidence if confidence in (HEURISTIC, RESIDUE, INFORMATIONAL) else CONFIRMED


def _accepts_all_signatures(matcher) -> bool:
    """True if a matcher's `scan` opts into the cross-signature view (an
    `all_signatures` keyword param). Keeps the call site backward-compatible with
    matchers that take only (target, signatures)."""
    try:
        return "all_signatures" in inspect.signature(matcher.scan).parameters
    except (ValueError, TypeError):
        return False


_RULE_KEYS = frozenset({"signature", "path_glob", "commit", "evidence"})


def _unknown_keys(rule: dict[str, Any]) -> list[str]:
    """Name the unknown keys of an allowlist rule. Takes the rule. Returns the keys, sorted."""
    return sorted(str(key) for key in rule if key not in _RULE_KEYS)


def unread_rule_notes(allowlist: list[dict[str, Any]] | None) -> list[str]:
    """Write one note for each allowlist rule with an unknown key. Takes the allowlist. Returns the
    notes."""
    notes = []
    for rule in allowlist or []:
        if isinstance(rule, dict) and _unknown_keys(rule):
            notes.append(f"An allowlist rule for {rule.get('signature', 'no signature')} has an unknown key "
                         f"({', '.join(_unknown_keys(rule))}) and accepts nothing. Correct the rule in your "
                         "saw config.")
    return notes


def _allowed(finding: Finding, allowlist: list[dict[str, Any]]) -> bool:
    """Match a finding against each allowlist rule by its signature and by each `path_glob`, `commit`
    and `evidence` the rule gives. Takes the finding and the allowlist. Returns whether a rule
    matches."""
    for rule in allowlist or []:
        if not isinstance(rule, dict):
            continue                       # defensive: skip a non-mapping rule (config is validated upstream)
        if _unknown_keys(rule):
            continue
        sig = rule.get("signature")
        glob = rule.get("path_glob")
        if not sig or sig != finding.signature_id:
            continue                       # path-only rules are too broad — ignored
        if glob and not fnmatch(finding.path, glob):
            continue
        if "commit" in rule and not _same_commit(rule["commit"], finding.commit_sha):
            continue
        if "evidence" in rule and rule["evidence"] != finding.evidence:
            continue
        return True
    return False


def _same_commit(named, found) -> bool:
    """Compare the commit a rule names with the commit a finding came from, by full id. Takes the
    rule's commit and the finding's. Returns whether they are the same commit."""
    named_id = full_object_id(named)
    return named_id is not None and named_id == full_object_id(found)


def run_matchers(target, matcher_names: list[str],
                 signatures_by_matcher: dict[str, list[dict[str, Any]]],
                 all_sigs: list[dict[str, Any]]) -> dict[str, list[Finding]]:
    """Run the named matchers over `target`, returning {matcher_name: [raw Finding, …]} in each
    matcher's own emission order. A per-file matcher reads the files the target was narrowed to; a
    whole-target matcher reads the target in full, as a chunked scan gives it. RAW: no allowlist/
    confidence/advisory decisions and no sort — those are `finalize`'s job, applied ONCE so the
    sequential and (merged) parallel paths are identical.
    Side effect: `target.read_errors` / `coverage_notes` accumulate as files are read."""
    out: dict[str, list[Finding]] = {}
    whole = None
    for name in matcher_names:
        matcher = REGISTRY.get(name)
        if not matcher:
            continue
        reads = target
        if not getattr(matcher, "partitionable", False):
            if whole is None:
                unnarrowed = getattr(target, "unnarrowed", None)
                whole = unnarrowed() if unnarrowed else target
            reads = whole
        sigs = signatures_by_matcher.get(name, [])
        with stalls_recorded() as stalled:
            findings = (matcher.scan(reads, sigs, all_signatures=all_sigs)
                        if _accepts_all_signatures(matcher) else matcher.scan(reads, sigs))
        target.read_errors.extend(f"{name}: {why}" for why in stalled)
        out[name] = list(findings)
    return out


def _undated(finding) -> dict:
    """A finding as `joined` compares it: without when it went in, which a scan of copies outside
    the repository cannot know."""
    return {key: value for key, value in finding.to_dict().items() if key != "went_in"}


def joined(first: ScanResult, second: ScanResult) -> ScanResult:
    """Join a second scan of the same update into the first. Takes both results. Returns the first,
    now holding each finding, advisory, note and error of both once."""
    for kept, added in ((first.findings, second.findings), (first.advisories, second.advisories),
                        (first.informational, second.informational)):
        seen = [_undated(item) for item in kept]
        kept.extend(item for item in added if _undated(item) not in seen)
    first.notes.extend(note for note in second.notes if note not in first.notes)
    first.keep_first_error(second.error)
    first.stored_payload = first.stored_payload or second.stored_payload
    return first


def unreadable(names) -> str:
    """Name the paths a scan could not read. Takes the paths. Returns the sentence a result carries
    as its error."""
    unique = sorted(set(names))
    shown = ", ".join(unique[:5]) + (" …" if len(unique) > 5 else "")
    return f"{len(unique)} path(s) unreadable: {shown}"


def finalize(display: str, source: str, by_matcher: dict[str, list[Finding]],
             matcher_order: list[str], read_errors: list[str], coverage_notes: list[str],
             opts, root, allowlist: list[dict[str, Any]] | None,
             all_sigs: list[dict[str, Any]], is_repo: bool = True, *,
             merges_left_unchecked: list[str] | None = None) -> ScanResult:
    """Turn raw per-matcher findings into a finished ScanResult. This is the SINGLE post-processing
    path shared by a sequential scan and a merged parallel scan — so a `-j` run is byte-identical to
    `-j 1`. Findings are consumed in `matcher_order` (the signatures' matcher order), preserving the
    matcher-major insertion order that the final `(-severity, path)` stable sort relies on for ties."""
    result = ScanResult(target=display, source=source)
    confidence_of = {s["id"]: _grade(s.get("confidence")) for s in all_sigs}
    when_installed = {s["id"]: s for s in all_sigs if "confidence_when_installed" in s}
    for name in matcher_order:
        for finding in by_matcher.get(name, []):
            if _allowed(finding, allowlist or []):
                continue
            if finding.advisory_only:
                # Advisory-tier (e.g. a dependency CVE): route OUT of `findings` so the verdict never
                # sees it — reported separately, never gates the scan.
                result.advisories.append(finding)
            elif confidence_of.get(finding.signature_id) == INFORMATIONAL:
                finding.confidence = INFORMATIONAL
                result.informational.append(finding)
            else:
                signature = when_installed.get(finding.signature_id)
                finding.confidence = (_grade(stated_at(signature, "confidence", finding.path))
                                      if signature else confidence_of.get(finding.signature_id, CONFIRMED))
                result.findings.append(finding)
    # Stable, useful ordering: severity desc, then path.
    result.findings.sort(key=lambda f: (-int(f.severity), f.path))
    result.advisories.sort(key=lambda f: (-int(f.severity), f.path))
    # A file that EXISTED but could not be read is a scan GAP, not a clean result — surface it so the
    # run fails CLOSED (service.scan turns any errored target into a non-zero exit). Findings from the
    # readable files are kept; the target is still marked errored.
    if read_errors and not result.error:
        result.error = unreadable(read_errors)
    if merges_left_unchecked:
        result.merges_left_unchecked = "; ".join(dict.fromkeys(merges_left_unchecked))
        result.error = "; ".join(filter(None, (result.error, result.merges_left_unchecked)))
    result.notes.extend(coverage_notes or [])
    result.notes.extend(note for note in unread_rule_notes(allowlist) if note not in result.notes)
    note = _payload_merge_note(result.findings)
    if note:
        result.notes.append(note)
    if root is not None:
        finding = _cleanup_residue(Path(root))
        if finding is not None:
            result.findings.append(finding)
        if is_repo:
            _grade_kept_copies(result, Path(root))
            note = _history_scope_note(root)
            if note:
                result.notes.append(note)
            if getattr(opts, "date_findings", False):
                result.notes.extend(date_findings(result.findings, Path(root)))
    return result


def _payload_merge_note(findings) -> str | None:
    """Say which merge commits carry a known payload that only a rewrite of history takes out.
    Takes the scan's findings. Returns the note, or None when there are none."""
    merges = sorted({f.commit_sha[:10] for f in findings
                     if f.vector == "evil-merge" and f.commit_sha and reported_only(f)})
    if not merges:
        return None
    return (f"{len(merges)} merge commit(s) in this repository's history carry a known payload: "
            f"{', '.join(merges)}. Run `saw fix amend` to take them out.")


def _grade_kept_copies(result: ScanResult, root: Path) -> None:
    """Grade what is found in the copies an older `saw fix` kept as residue, and say which ones
    `saw fix` removes. Takes the result and the repository. Returns nothing; the target errors when
    git could not say which copies are kept."""
    copies = kept_copies.proven(root)
    if copies is None:
        result.keep_first_error(f"git could not say what {ROLLBACK_DIR}/ holds; run `saw scan` again")
        return
    if not copies:
        return
    kept_at = {c.path for c in copies}
    for finding in result.findings:
        if finding.path in kept_at:
            finding.confidence = RESIDUE
    fixed = sum(c.fix_committed for c in copies)
    note = (f"{len(copies)} file(s) in {ROLLBACK_DIR}/ are copies an older `saw fix` kept of files "
            "it changed or took out.")
    if fixed:
        note += f" Run `saw fix` to remove the {fixed} whose fix is committed."
    if fixed < len(copies):
        note += f" {len(copies) - fixed} stay until their fix is committed."
    result.notes.append(note)


def _cleanup_residue(root: Path) -> Finding | None:
    """Files a cleanup backed up and then did not change.

    The rollback store holds the original of every file a fix rewrote, so a copy of one that is
    byte-identical to the live file means the backup happened and the rewrite did not. Nothing new
    executes, and the tree is not what the project would carry — the state neither CLEAN nor
    INFECTED could express. Comparing bytes to bytes, so there is no shape to be wrong about."""
    rollback = root / ROLLBACK_DIR
    unchanged: list[str] = []
    try:
        if not rollback.is_dir():
            return None
        for original in sorted(rollback.rglob("*")):
            if not original.is_file() or original.is_symlink():
                continue
            relative = original.relative_to(rollback)
            live = root / relative
            try:
                if live.is_file() and live.read_bytes() == original.read_bytes():
                    unchanged.append(str(relative))
            except OSError:
                continue
    except OSError:
        return None
    if not unchanged:
        return None
    shown = ", ".join(unchanged[:5]) + (" …" if len(unchanged) > 5 else "")
    return Finding(
        signature_id="cleanup-residue",
        category="remediation-residue",
        severity=Severity.LOW,
        path=unchanged[0],
        description=f"A cleanup backed up {len(unchanged)} file(s) here and then left them "
                    f"unchanged: {shown}. Nothing new executes, and this is not what the project "
                    "would carry.",
        remediation="Re-run the cleanup, or restore these from the stored originals and "
                    "clean them by hand.",
        confidence=RESIDUE,
        composed_evidence=True,
    )


_HISTORY_ROUNDS = 20


def attach_history_note(result, root, opts, signatures, allowlist) -> None:
    """Add what history still stores to a completed scan of one local target, if it was asked for.

    Every local scan lands here, so `--history` cannot be wired into one path and silently do
    nothing on the other: it was live for a single repository and a no-op for a fleet.
    """
    if not getattr(opts, "history", False):
        return
    result.notes = [n for n in result.notes if not n.startswith(_CHECKED_OUT_ONLY)]
    reading = history_reading(root, opts, signatures, allowlist)
    if reading.text:
        result.notes.append(reading.text)
    if reading.found_payload:
        result.stored_payload = reading.text


@dataclass(frozen=True)
class HistoryReading:
    """What a read of a repository's stored history came to: the sentence that says so, and whether
    it found a confirmed payload there."""

    text: str | None
    found_payload: bool = False


def history_residue_note(root, opts, signatures, allowlist) -> str | None:
    """Say what the repository still stores that a scan of the files checked out cannot see. Takes
    the root, the scan options, the signatures and the allowlist. Returns the sentence."""
    return history_reading(root, opts, signatures, allowlist).text


def history_reading(root, opts, signatures, allowlist) -> HistoryReading:
    """What the repository still STORES that a scan of the working tree cannot see.

    Coverage, never a finding: nothing here runs on clone or on build, and gating on it would turn
    every correctly remediated repository red and cost the exit code its meaning. CONFIRMED only —
    a heuristic shape in a five-year-old commit is a line the operator dismisses every scan.

    Bounded by ROUNDS, one stored version of each path per round, because a path CI rewrites every
    run carries a thousand versions and a payload carries one or two. MEASURED here: 1 round covers
    74% of paths completely, 20 covers 98.6%.
    """
    try:
        return _history_residue_note(root, opts, signatures, allowlist)
    except Exception as exc:
        # Total by contract. This runs after the tree scan, and a raise here reached a caller that
        # discarded the whole ScanResult — turning a real INFECTED verdict into "could not scan".
        return HistoryReading(f"History could not be read ({type(exc).__name__}), so whether this "
                              "repository still stores a payload is UNKNOWN, not no.")


def _may_read_beyond_local(opts) -> bool:
    """Decide whether a history read may go past what the repository holds. Takes the scan options.
    Returns True when the operator allowed it, either by flag or by answering."""
    if getattr(opts, "external_audit", False):
        return True
    ask = getattr(opts, "confirm_remote_read", None)
    try:
        return bool(ask and ask())
    except Exception:
        return False


def _history_residue_note(root, opts, signatures, allowlist) -> HistoryReading:
    from stayawake.bots.security.targets.history import HistoryTarget, versions_by_path
    from stayawake.lib.git.query import holds_its_objects, stored_link_targets
    offline = not _may_read_beyond_local(opts)
    versions, complete = versions_by_path(root, offline=offline)
    links, every_link = stored_link_targets(root, offline=offline)
    finish = ("" if not offline or holds_its_objects(root) else
              " Clone this repository again, or re-run with `--external`, to read the rest.")
    if not versions and not links:
        # A failed git command degrades to an empty result, so "git could not answer" and "there is
        # genuinely nothing here" arrive identically; `complete` is what separates them. Silence is
        # what this note exists to end, but a fresh repository has honestly nothing to report.
        if complete and every_link:
            return HistoryReading("History was read: this repository stores no earlier version of "
                                  "any path.")
        return HistoryReading("History could not be read: nothing was returned for this repository, so "
                              f"whether it still stores a payload is UNKNOWN, not no.{finish}")
    hits, scanned, unread, elsewhere = [], 0, set(), set()
    for index in range(_HISTORY_ROUNDS):
        target = HistoryTarget(root, str(root), opts, versions, index,
                               links if index == 0 else {})
        if index and not len(target):
            break
        scanned += len(target)
        result = scan_target(target, signatures, allowlist)
        hits += [f for f in result.findings if f.confidence == CONFIRMED and not f.commit_sha]
        unread |= set(target.read_errors)
        if result.error_besides_unchecked_merges:
            unread |= set(target.iter_files()) - {f.path for f in result.findings}
        elsewhere |= target.kept_elsewhere
    beyond = sum(max(len(v) - _HISTORY_ROUNDS, 0) for v in versions.values())
    cut = ""
    if not complete or not every_link:
        cut += " Not all of what it stores could be enumerated."
    if beyond:
        past = sum(1 for v in versions.values() if len(v) > _HISTORY_ROUNDS)
        cut += (f" {beyond} earlier version(s) of {past} path(s) are past the {_HISTORY_ROUNDS} "
                "versions of each path it reads, so whether they hold a payload is UNKNOWN, not no.")
    cut += finish
    if unread:
        # By PATH, not by failed attempt: every version is read once per matcher, so counting
        # attempts inflated this fivefold and drove the number reported as read negative.
        scanned -= len(unread)
        cut += f" {len(unread)} stored version(s) could not be read at all."
    if elsewhere:
        scanned -= len(elsewhere)
        cut += (f" {len(elsewhere)} stored version(s) are in Git LFS and were not checked. Run "
                "`git lfs fetch --all`, then scan again.")
    if not hits:
        if complete and every_link and not unread and not elsewhere and not beyond:
            return HistoryReading(f"History was read: no confirmed payload in {scanned} stored "
                                  f"version(s) across {len(versions)} path(s).{cut}")
        return HistoryReading(f"History was read in part: no confirmed payload in {scanned} stored "
                              f"version(s) across {len(versions)} path(s), so whether it still "
                              f"stores one is UNKNOWN, not no.{cut}")
    paths = sorted({f.path for f in hits})
    payloads = [path for path in paths if path not in links]
    redirects = [path for path in paths if path in links]
    named = payloads[:3] + redirects[:2]
    named += (payloads[3:] + redirects[2:])[:max(0, 5 - len(named))]
    shown = [textsafe.plain(path, limit=200) for path in named]
    more = len(paths) - len(named)
    return HistoryReading(f"{len(paths)} file(s) are still stored with the payload in this "
                          f"repository's history: {'; '.join(shown)}"
                          f"{f'; and {more} more' if more > 0 else ''}. Run `saw fix amend` to "
                          f"take them out.{cut}", found_payload=True)


_CHECKED_OUT_ONLY = "This covers the files checked out now,"


def _history_scope_note(root) -> str | None:
    """Say what a scan of the files checked out now leaves to `saw scan --history`. Takes the
    repository root. Returns the note, or None when nothing else is stored or it cannot be counted."""
    try:
        n = gitutil.commit_count(root)
        branches, tags = gitutil.ref_counts(root)
    except OSError:
        return None
    if n is None:
        return None
    earlier, others = n - 1, max(branches - 1, 0)
    parts = []
    if earlier:
        parts.append(f"{earlier} earlier {'commit' if earlier == 1 else 'commits'}")
    if others:
        parts.append(f"{others} other {'branch' if others == 1 else 'branches'}")
    if tags:
        parts.append(f"{tags} {'tag' if tags == 1 else 'tags'}")
    if not parts:
        return None
    return (f"{_CHECKED_OUT_ONLY} not the {', '.join(parts)}. Run `saw scan --history` to check "
            "those too.")


def scan_target(target, signatures_by_matcher: dict[str, list[dict[str, Any]]],
                allowlist: list[dict[str, Any]] | None = None) -> ScanResult:
    """Scan ONE target with EVERY matcher, sequentially — the single-worker path and the reference
    for the parallel path, which splits the same matchers across file-chunks and merges into
    the same `finalize`."""
    all_sigs = every_signature(signatures_by_matcher)
    order = list(signatures_by_matcher.keys())
    with one_pass():
        return _scan_target(target, signatures_by_matcher, allowlist, all_sigs, order)


def _scan_target(target, signatures_by_matcher, allowlist, all_sigs, order) -> ScanResult:
    """Run every matcher over a target, and over what it reads beside its files, inside one pass.
    Takes the target, the signatures by matcher, the allowlist, every signature and the matcher
    order. Returns the result."""
    try:
        by_matcher = run_matchers(target, order, signatures_by_matcher, all_sigs)
        beside = None
        try:
            beside = target.read_beside() if hasattr(target, "read_beside") else None
            found_beside = (run_matchers(beside, order, signatures_by_matcher, all_sigs)
                            if beside else {})
        except Exception:
            target.read_errors.extend((beside or target).iter_files())
            found_beside = {}
        for name, found in found_beside.items():
            known = {(f.signature_id, f.path) for f in by_matcher.get(name, [])}
            by_matcher.setdefault(name, []).extend(
                f for f in found if (f.signature_id, f.path) not in known)
        root = (None if getattr(target, "names_one_file", False)
                or not getattr(target, "reads_checkout", True) else getattr(target, "scan_root", None))
        return finalize(target.display, target.source, by_matcher, order,
                        getattr(target, "read_errors", None) or [],
                        getattr(target, "coverage_notes", None) or [],
                        getattr(target, "opts", None), root,
                        allowlist, all_sigs, getattr(target, "is_repo", True),
                        merges_left_unchecked=getattr(target, "merges_left_unchecked", None) or [])
    except Exception as exc:  # never let one bad repo abort the whole sweep
        return ScanResult(target=target.display, source=target.source,
                          error=f"{type(exc).__name__}: {exc}")
