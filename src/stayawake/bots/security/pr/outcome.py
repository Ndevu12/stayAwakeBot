#!/usr/bin/env python3
"""What one `saw fix amend` run established, as structure — plus the single line it renders to.

The verdict used to be recovered from the sentence the run printed (`"force-updated '" not in
line`), so a reword moved the exit code without anyone touching a decision. Here the decision IS
the structure and prose runs one way only: outcome → line. Nothing reads the line back.

Two conditions leave the payload reachable after every branch has moved, and both are verdicts
rather than footnotes: a tag still pointing at the replaced commit is a published entry point no
branch update touches (one `git clone --branch` puts it back on disk), and no action the origin
owner takes removes an object from a fork. Whether a repository has forks is not knowable without
the network, so *not established* is its own answer — a run that could not look must not read as a
run that looked and found none.

`needs_review` is fail-closed — a reason counts as review unless it is named in
`_NEEDING_NO_ACTION` — so a cause added later flags until someone decides it does not.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import Iterable, Sequence

from stayawake.core.identity.classify import NOREPLY_NEXT_STEP
from stayawake.utils import textsafe


class Cause(Enum):
    """One distinct answer about why nothing moved, or what is still reachable now that it has.

    Distinct members, because an operator acts differently on each: a commit shape the tool does
    not model is a gap to report, while a merge that will not resolve cleanly is a conflict to
    resolve by hand. Collapsed into one "could not replace" both read as the tool giving up.
    """

    NOT_A_GIT_REPOSITORY = "not-a-git-repository"
    WORKING_TREE_NOT_CLEAN = "working-tree-not-clean"
    NO_REMOTE = "no-remote"
    NO_CREDENTIAL = "no-credential"
    SCAN_DID_NOT_FINISH = "scan-did-not-finish"
    NO_CONFIRMED_PAYLOAD = "no-confirmed-payload"
    MANY_CONFIRMED_COMMITS = "many-confirmed-commits"
    CONFIRMED_COMMIT_UNRESOLVED = "confirmed-commit-unresolved"
    COMMIT_ON_NO_BRANCH = "commit-on-no-branch"
    REMOTE_BRANCH_UNREADABLE = "remote-branch-unreadable"
    COMMIT_SHAPE_NOT_MODELLED = "commit-shape-not-modelled"
    PAYLOAD_IN_A_SUBMODULE = "payload-in-a-submodule"
    REPLACEMENT_NOT_WRITTEN = "replacement-not-written"
    REPLACEMENT_DID_NOT_APPLY = "replacement-did-not-apply"
    PAYLOAD_PREDATES_THIS_COMMIT = "payload-predates-this-commit"
    PAYLOAD_CHANGED_AFTER_THIS_COMMIT = "payload-changed-after-this-commit"
    PAYLOAD_STILL_REACHABLE = "payload-still-reachable"
    COMMIT_RECORDS_MORE_THAN_A_REPLACEMENT_CARRIES = "commit-records-more-than-a-replacement-carries"
    MERGE_WOULD_NOT_RESOLVE = "merge-would-not-resolve"
    RECONSTRUCTION_UNAVAILABLE = "reconstruction-unavailable"
    REPLAY_FAILED = "replay-failed"
    PUSH_REFUSED = "push-refused"
    PUSH_REFUSED_PRIVATE_EMAIL = "push-refused-private-email"
    COMMITTED_UNDER_NOREPLY = "committed-under-noreply"
    NOT_PERMITTED_TO_REWRITE = "not-permitted-to-rewrite"
    REMOTE_REFS_UNREADABLE = "remote-refs-unreadable"
    REPLACEMENTS_UNSIGNED = "replacements-unsigned"
    PUSH_REFUSED_AUTHOR_ADDRESS_PRIVATE = "push-refused-author-address-private"
    NO_COMMITTER_IDENTITY = "no-committer-identity"
    REPLACEMENT_LOSES_MORE_THAN_THE_PAYLOAD = "replacement-loses-more-than-the-payload"
    CAPTURE_FAILED = "capture-failed"
    REPLAY_CHANGED_UNRELATED_COMMITS = "replay-changed-unrelated-commits"
    LEFT_PART_WAY = "left-part-way"
    BRANCH_PROTECTED = "branch-protected"
    PROTECTION_UNKNOWN = "protection-unknown"
    PUSH_NOT_CONFIRMED = "push-not-confirmed"
    REMOTE_DID_NOT_MOVE = "remote-did-not-move"
    LOCAL_MISSING_REMOTE_COMMITS = "local-missing-remote-commits"
    TAGS_AT_REPLACED_COMMIT = "tags-at-replaced-commit"
    TAGS_NOT_ESTABLISHED = "tags-not-established"
    FORKS_EXIST = "forks-exist"
    FORKS_NOT_ESTABLISHED = "forks-not-established"
    PREVIOUS_OBJECTS_UNCOLLECTED = "previous-objects-uncollected"
    PAYLOAD_NEEDS_MANUAL_RECOVERY = "payload-needs-manual-recovery"
    FILE_RESTORED_FROM_A_PARENT = "file-restored-from-a-parent"
    FILE_RESTORED_TO_A_CLEAN_VERSION = "file-restored-to-a-clean-version"
    FILE_REPLACED_WITH_SUPPLIED_CONTENT = "file-replaced-with-supplied-content"
    SUPPLIED_CONTENT_REJECTED = "supplied-content-rejected"
    SUPPLIED_CONTENT_UNWRITABLE = "supplied-content-unwritable"
    HISTORY_TOO_LARGE_TO_ENUMERATE = "history-too-large-to-enumerate"
    HISTORY_INCOMPLETE = "history-incomplete"
    HISTORY_UNREADABLE = "history-unreadable"
    MERGES_LEFT_UNCHECKED = "merges-left-unchecked"
    BRANCH_NAMES_NO_COMMIT = "branch-names-no-commit"
    SAVED_WORK_CLEANED_HERE = "saved-work-cleaned-here"
    PAYLOAD_REACHABLE_FROM_OTHER_REFS = "payload-reachable-from-other-refs"
    REMOVAL_NOT_CONFIRMED = "removal-not-confirmed"
    REMOTE_COPY_NOT_REFRESHED = "remote-copy-not-refreshed"
    ARRIVALS_UNDECIDED = "arrivals-undecided"
    ARRIVALS_KEPT = "arrivals-kept"
    ARRIVALS_IN_FIRST_COMMIT = "arrivals-in-first-commit"
    ARRIVALS_UNREAD = "arrivals-unread"
    ARRIVALS_NOT_RECORDED = "arrivals-not-recorded"
    ARRIVALS_RECORD_UNREADABLE = "arrivals-record-unreadable"
    ARRIVALS_DELIVERY_GONE = "arrivals-delivery-gone"
    ARRIVALS_ANSWERS_NOT_SAVED = "arrivals-answers-not-saved"
    ARRIVED_COPIES_REMAIN = "arrived-copies-remain"
    HISTORY_PARTLY_READ = "history-partly-read"
    LARGE_FILES_NOT_READ_IN_FULL = "large-files-not-read-in-full"
    PAST_COMMITS_READ_IN_PART = "past-commits-read-in-part"
    SUBMODULES_NOT_READ = "submodules-not-read"


_NEEDING_NO_ACTION = frozenset({Cause.PREVIOUS_OBJECTS_UNCOLLECTED, Cause.NO_CONFIRMED_PAYLOAD,
                                Cause.SAVED_WORK_CLEANED_HERE, Cause.ARRIVALS_KEPT,
                                Cause.LARGE_FILES_NOT_READ_IN_FULL, Cause.SUBMODULES_NOT_READ,
                                Cause.COMMITTED_UNDER_NOREPLY, Cause.REPLACEMENTS_UNSIGNED})


@dataclass(frozen=True)
class Reason:
    """One cause, with the identifier the operator needs to act on it (a branch, a tag, a count)."""

    cause: Cause
    detail: str = ""
    subjects: str = ""
    """The things to go and look at, when `detail` is a count rather than an identifier. A count
    with nothing named is not actionable: "2 confirmed past commits" leaves the operator with
    nowhere to start."""
    said: str = ""
    """What the remote said when it refused, in its own words, with addresses and credentials
    taken out."""


@dataclass(frozen=True)
class BranchResult:
    """One branch that reached the payload, and whether its remote ref actually moved."""

    name: str
    force_updated: bool
    reason: Reason | None = None


@dataclass(frozen=True)
class AmendOutcome:
    """One repository's run: what moved, what did not, and what is still reachable.

    `completed` describes the act — every branch that reached the payload was force-updated.
    `needs_review` describes the operator's remaining work, which outlives a completed act: a
    reachable tag or an existing fork still carries the payload after every branch has moved.
    """

    repository: str
    completed: bool
    commit: str = ""
    branches: tuple[BranchResult, ...] = ()
    reasons: tuple[Reason, ...] = ()
    removed: tuple[str, ...] = ()
    recovery: str = ""
    """Where the pre-rewrite history was captured, when a run left branches on rewritten history it
    could not put back. Empty otherwise. The one artifact that lets the operator undo the move."""
    checkout: tuple[str, ...] = ()
    """What cleaning the operator's checkout did, one clause each. Empty when it was not asked."""
    checkout_settled: bool = True
    """Whether that checkout ended clean."""

    def __post_init__(self) -> None:
        if self.completed and not self.branches:
            raise ValueError("completed with no branch force-updated")
        if self.completed and not all(b.force_updated for b in self.branches):
            raise ValueError("completed while a branch was left behind")

    @property
    def needs_review(self) -> bool:
        """Whether a person still has to act. Read from the structure, never from the rendered
        line — that is the defect this type exists to close.

        A refusal is graded on its reason. `not completed` used to decide this on its own, which
        made every refusal need review — including "this repository is clean", so a sweep of forty
        repositories reported thirty-nine as needing work and the grading below could never run.
        A branch that reached the payload and did not move is different: that IS work, whatever
        the reasons say.
        """
        if self.branches and not self.completed:
            return True
        if not self.checkout_settled:
            return True
        return any(r.cause not in _NEEDING_NO_ACTION for r in self.reasons)


def with_checkout(outcome: AmendOutcome, clauses: Sequence[str], *,
                  settled: bool) -> AmendOutcome:
    """`outcome` with what cleaning the operator's checkout did. Takes the outcome, the clauses and
    whether the checkout ended clean. Returns the new outcome."""
    return replace(outcome, checkout=tuple(clauses), checkout_settled=settled)


def with_reasons(outcome: AmendOutcome, reasons: Sequence[Reason]) -> AmendOutcome:
    """`outcome` with more reasons. Takes the outcome and the reasons. Returns the new outcome."""
    return replace(outcome, reasons=tuple(outcome.reasons) + tuple(reasons))


def refused(repository: str, cause: Cause, detail: str = "", subjects: str = "",
            recovery: str = "", also: tuple[Reason, ...] = ()) -> AmendOutcome:
    """Nothing was force-updated, and this is the leading reason why. No ref moved.

    `recovery` is set only on a refusal that already moved branches and could not put them back;
    it names where the pre-rewrite history was captured. `also` carries further reasons to report
    alongside the leading one.
    """
    return AmendOutcome(repository=repository, completed=False,
                        reasons=(Reason(cause, detail, subjects),) + tuple(also),
                        recovery=recovery)


def amended(repository: str, commit: str, branches: Sequence[BranchResult],
            reasons: Iterable[Reason] = (), removed: Iterable[str] = (),
            recovery: str = "") -> AmendOutcome:
    """The replacement was pushed at the branches that reached the payload.

    `completed` follows the pushes rather than the caller's word, so a run that left a branch on
    the payload cannot be reported as done. `recovery` names the captured pre-rewrite history when
    a branch was moved and could not be put back.
    """
    acted = tuple(branches)
    if not acted:
        raise ValueError("an amend that touched no branch is a refusal, not an amend")
    return AmendOutcome(repository=repository,
                        completed=all(b.force_updated for b in acted),
                        commit=commit, branches=acted, reasons=tuple(reasons),
                        removed=tuple(removed), recovery=recovery)


_PHRASE = {
    Cause.NOT_A_GIT_REPOSITORY: "not a git repository",
    Cause.WORKING_TREE_NOT_CLEAN: "working tree is not clean; commit or stash first",
    Cause.NO_REMOTE: "no remote",
    Cause.NO_CREDENTIAL: "no credential",
    Cause.NOT_PERMITTED_TO_REWRITE: "this identity may not rewrite here",
    Cause.REMOTE_REFS_UNREADABLE: "the remote branches could not be refreshed",
    Cause.REPLACEMENTS_UNSIGNED:
        "the new commits are not signed: no key on this machine signs for your GitHub account",
    Cause.NO_COMMITTER_IDENTITY:
        "this repository resolves no user.name and user.email, so the rewrite would be recorded "
        "against an identity git invented",
    Cause.REPLACEMENT_LOSES_MORE_THAN_THE_PAYLOAD:
        "the replacement would drop content the finding does not cover",
    Cause.CAPTURE_FAILED: "the previous commits could not be captured first",
    Cause.REPLAY_CHANGED_UNRELATED_COMMITS: "replaying changed commits it should not have",
    Cause.BRANCH_PROTECTED: "the branch blocks force-pushes — allow force-pushes on it, or remove its protection, then run again; the amended history is on",
    Cause.PROTECTION_UNKNOWN:
        "the protection rule could not be read — the amended history is on",
    Cause.PUSH_NOT_CONFIRMED:
        "the push was accepted and the remote could not be read back, so this branch may or may "
        "not have moved",
    Cause.REMOTE_DID_NOT_MOVE: "the remote branch did not move",
    Cause.LOCAL_MISSING_REMOTE_COMMITS:
        "this clone does not have everything the remote branch has, so a force-update would "
        "delete commits nothing here has seen",
    Cause.LEFT_PART_WAY:
        "branches were moved and could not be put back — inspect this repository",
    Cause.SCAN_DID_NOT_FINISH: "the scan did not finish",
    Cause.NO_CONFIRMED_PAYLOAD:
        "no confirmed payload in the checkout or in the repository's past commits",
    Cause.MANY_CONFIRMED_COMMITS: "{detail} confirmed past commits",
    Cause.CONFIRMED_COMMIT_UNRESOLVED: "the confirmed commit could not be resolved",
    Cause.COMMIT_ON_NO_BRANCH: "the commit is not on any branch",
    Cause.REMOTE_BRANCH_UNREADABLE: "a remote branch could not be read",
    Cause.PAYLOAD_IN_A_SUBMODULE:
        "the payload is in a submodule, which this repository only points at",
    Cause.REPLACEMENT_NOT_WRITTEN: "the replacement could not be written",
    Cause.REPLACEMENT_DID_NOT_APPLY: "the replacement did not change what it named",
    Cause.PAYLOAD_STILL_REACHABLE:
        "the rebuilt history still reaches the payload, so nothing was moved",
    Cause.PAYLOAD_CHANGED_AFTER_THIS_COMMIT:
        "a later commit edited a reported file and it still carries the payload there",
    Cause.PAYLOAD_PREDATES_THIS_COMMIT:
        "the payload was already there before this commit, so replacing this one does not "
        "remove it",
    Cause.COMMIT_RECORDS_MORE_THAN_A_REPLACEMENT_CARRIES:
        "this commit records something a replacement cannot reproduce",
    Cause.COMMIT_SHAPE_NOT_MODELLED: "this commit shape is not modelled",
    Cause.MERGE_WOULD_NOT_RESOLVE: "the merge would not resolve cleanly",
    Cause.RECONSTRUCTION_UNAVAILABLE: "the replacement could not be built",
    Cause.REPLAY_FAILED: "the replay failed; branches left as they stood",
    Cause.PUSH_REFUSED: "the push was refused",
    Cause.COMMITTED_UNDER_NOREPLY: "committed as {detail} so your own address is not published",
    Cause.PUSH_REFUSED_PRIVATE_EMAIL:
        "the push of {detail} was refused because GitHub keeps your email address private — "
        + NOREPLY_NEXT_STEP,
    Cause.PUSH_REFUSED_AUTHOR_ADDRESS_PRIVATE:
        "the push of {detail} was refused because GitHub keeps your email address private, and a "
        "commit amend republishes there keeps its original author address",
    Cause.TAGS_AT_REPLACED_COMMIT: "tags still point at it",
    Cause.PAYLOAD_REACHABLE_FROM_OTHER_REFS:
        "still reachable from {detail} — a tag, stash, or another ref can put it back; clear it there too",
    Cause.REMOVAL_NOT_CONFIRMED:
        "could not confirm the payload is gone from {detail}; look there before relying on this "
        "run",
    Cause.REMOTE_COPY_NOT_REFRESHED:
        "your copy of the remote branches could not be brought up to date, so it may still point "
        "at the replaced commits; fetch before you merge from it",
    Cause.FORKS_EXIST: "forks still carry it",
    Cause.TAGS_NOT_ESTABLISHED:
        "whether a tag still points at the replaced commit could not be established",
    Cause.FORKS_NOT_ESTABLISHED: "could not check for forks",
    Cause.PREVIOUS_OBJECTS_UNCOLLECTED: "previous objects remain until collected",
    Cause.PAYLOAD_NEEDS_MANUAL_RECOVERY:
        "{detail} confirmed finding(s) here need manual recovery — this verb could not remove them",
    Cause.SAVED_WORK_CLEANED_HERE:
        "the payload was taken out of your saved work on {detail}, on this machine; saved work is "
        "never pushed",
    Cause.FILE_RESTORED_FROM_A_PARENT:
        "{detail} was restored from a parent because the merge dropped it — confirm it should be kept",
    Cause.FILE_RESTORED_TO_A_CLEAN_VERSION:
        "{detail} was put back to an earlier clean version in place of the payload — confirm it should "
        "be kept",
    Cause.FILE_REPLACED_WITH_SUPPLIED_CONTENT:
        "{detail} was replaced with content you supplied in place of the payload — confirm it should "
        "be kept",
    Cause.SUPPLIED_CONTENT_REJECTED:
        "the content you supplied for {detail} carries a payload itself, so it was not used — supply "
        "a different version",
    Cause.SUPPLIED_CONTENT_UNWRITABLE:
        "the content you supplied for {detail} could not be written, so it was not used",
    Cause.HISTORY_TOO_LARGE_TO_ENUMERATE:
        "a reported file changed too many times to enumerate its history safely — recover it by hand",
    Cause.HISTORY_INCOMPLETE:
        "this clone does not hold its whole history — fetch it in full, then run this again",
    Cause.HISTORY_UNREADABLE:
        "git could not read {detail} — check the repository with `git fsck`, then run this again",
    Cause.MERGES_LEFT_UNCHECKED: "{detail}, so the history is not called clean",
    Cause.BRANCH_NAMES_NO_COMMIT:
        "{detail} names no commit this clone holds — repair or delete it, then run this again",
    Cause.ARRIVALS_UNDECIDED:
        "{detail} file(s) added in the same commit as the malware are your decision and were kept "
        "for now — run saw fix amend in this repository, on a terminal, to decide them",
    Cause.ARRIVALS_KEPT:
        "you kept {detail} file(s) added in the same commit as the malware",
    Cause.ARRIVALS_IN_FIRST_COMMIT:
        "the malware is in this repository's first commit — review that commit's other files "
        "yourself",
    Cause.ARRIVALS_UNREAD:
        "git could not read what else was added with the malware — check the repository with "
        "`git fsck`, then run this again",
    Cause.ARRIVALS_RECORD_UNREADABLE:
        "{detail} could not be read — review the commits that brought the malware yourself, then "
        "delete it",
    Cause.ARRIVALS_NOT_RECORDED:
        "{detail} file(s) added in the same commit as the malware are your decision and were kept "
        "— review them yourself",
    Cause.ARRIVALS_DELIVERY_GONE:
        "the commit that added {detail} is no longer in your history, so no copy was taken out — "
        "review them yourself",
    Cause.HISTORY_PARTLY_READ:
        "{detail} file version(s) in past commits were not read in full — review them yourself",
    Cause.LARGE_FILES_NOT_READ_IN_FULL:
        "{detail} file version(s) in past commits are kept in Git LFS and were not checked. "
        "Run `git lfs fetch --all`, then run this again.",
    Cause.PAST_COMMITS_READ_IN_PART:
        "only {detail} of the file versions the repository keeps were read — review the rest "
        "yourself",
    Cause.SUBMODULES_NOT_READ:
        "{detail} submodule version(s) in past commits are kept in other repositories and were not "
        "read",
    Cause.ARRIVED_COPIES_REMAIN:
        "a copy of a file that came in with the malware is still on {detail} — review it there",
    Cause.ARRIVALS_ANSWERS_NOT_SAVED:
        "your answers about {detail} file(s) added in the same commit as the malware could not be "
        "saved — you may be asked again",
}

_UNNAMED_CAUSE = "the run did not say why"
_NOTHING_MOVED = "nothing was force-updated"
_NOT_FULLY_UPDATED = "the remote was not fully updated"


_DETAIL_ROOM = 120
_SAID_ROOM = 240


def names_that_fit(names, room: int = _DETAIL_ROOM) -> str:
    """Join names for one clause, as many as fit its room. Takes the names and the room. Returns them
    in order, each once, ending "and N more" when some did not fit."""
    names = list(dict.fromkeys(names))
    shown: list[str] = []
    for at, name in enumerate(names):
        rest = len(names) - at - 1
        tail = f" and {rest} more" if rest else ""
        if len(", ".join([*shown, name]) + tail) > room:
            if shown:
                break
            name = name[:max(room - len(tail) - 1, 1)] + "…"
        shown.append(name)
    rest = len(names) - len(shown)
    return ", ".join(shown) + (f" and {rest} more" if rest else "")


def _clause(reason: Reason) -> str:
    """One cause as prose. A phrase carrying `{detail}` places the identifier itself — a count
    reads as a count, not as a parenthetical after one."""
    detail = textsafe.plain(reason.detail, _DETAIL_ROOM)
    phrase = _PHRASE.get(reason.cause, _UNNAMED_CAUSE)
    if "{detail}" in phrase:
        phrase, detail = phrase.format(detail=detail), textsafe.plain(reason.subjects, 120)
    clause = f"{phrase} ({detail})" if detail else phrase
    said = textsafe.plain(reason.said, _SAID_ROOM)
    return f"{clause} — the remote said: {said}" if said else clause


def _quoted(names: Iterable[str]) -> str:
    return ", ".join(f"'{textsafe.plain(name, 60)}'" for name in names)


_REMOVED_SHOWN = 5


def render_amend_line(outcome: AmendOutcome) -> str:
    """The one operator line for a run.

    The ONLY place this flow turns structure into prose. Nothing parses the result, so rewording
    it can move no verdict and no exit code. Every attacker-influenced field (repository, branch,
    detail) goes through `textsafe.plain`, so a crafted name cannot break the line or forge a
    workflow command in a CI log.
    """
    repository = textsafe.plain(outcome.repository, 120)
    clauses = [_clause(r) for r in outcome.reasons] + [
        textsafe.plain(c, 300) for c in outcome.checkout]
    if outcome.recovery:
        clauses.append(f"your original history is saved at {textsafe.plain(outcome.recovery, 200)}")
    if not outcome.branches:
        return f"{repository}: {_NOTHING_MOVED}" + (f" — {'; '.join(clauses)}" if clauses else "")
    acts = []
    moved = [b.name for b in outcome.branches if b.force_updated]
    left = [b.name for b in outcome.branches if not b.force_updated]
    if moved:
        acts.append(f"force-updated {_quoted(moved)}")
    if left:
        acts.append(f"{_quoted(left)} {'was' if len(left) == 1 else 'were'} not force-updated")
        clauses = [_clause(b.reason) for b in outcome.branches
                   if not b.force_updated and b.reason is not None] + clauses
    line = f"{repository}: {'; '.join(acts)}"
    if outcome.commit:
        line += f" (commit {textsafe.plain(outcome.commit, 40)})"
    if outcome.removed and outcome.completed:
        shown = ", ".join(textsafe.plain(p, 120) for p in outcome.removed[:_REMOVED_SHOWN])
        rest = len(outcome.removed) - _REMOVED_SHOWN
        line += f"; removed {shown}" + (f" and {rest} more" if rest > 0 else "")
    if not outcome.completed:
        clauses.insert(0, _NOT_FULLY_UPDATED)
    return line + (f"; {'; '.join(clauses)}" if clauses else "")
