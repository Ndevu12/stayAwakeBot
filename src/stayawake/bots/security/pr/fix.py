#!/usr/bin/env python3
"""`saw fix` — prepare a cleanup branch, or submit it as a PR."""
from __future__ import annotations

import tempfile
from dataclasses import dataclass, replace
from pathlib import Path

from stayawake.lib.adapters import github_api
from stayawake.lib import git as gitutil
from stayawake.lib.git.merge.liveness import introduced_liveness, PRESENT, GONE
from stayawake.utils import scratch
from stayawake.utils.streaming import status
from stayawake.bots.security.scanner import scan_target
from stayawake.bots.security.targets import LocalRepoTarget
from stayawake.bots.security.models import ROLLBACK_DIR, CONFIRMED, HEURISTIC, confirmed_for_removal
from stayawake.bots.security.remediation import delivery, live, manifest
from stayawake.bots.security import remediation
from stayawake.bots.security.remediation import installed
from stayawake.bots.security.remediation.preserve import Preserved
from stayawake.core import proposal
from stayawake.bots.security.pr import arrivals_for_fix, dependency_questions, held
from stayawake.bots.security.pr.constants import FIX_BRANCH, PARTIAL_LABEL
from stayawake.bots.security.pr.branches import choose_fix_branch
from stayawake.bots.security.pr.fix_verdict import (
    Arrivals, BaseFix, BaseState, Checkout, CheckoutDetail, FixVerdict, History, checkout_of)
from stayawake.bots.security.pr.render import (
    PARTIAL_MARK, manual_review_lines, computed_review_lines, suspicious_review_lines,
    _issue_spec, _pr_body, _render_submit, passed_over_lines)

class _Frozen:
    """A finding whose `confidence` is read once."""
    __slots__ = ("_inner", "confidence")

    def __init__(self, inner):
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "confidence", getattr(inner, "confidence", None))

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def __setattr__(self, name, value):
        raise AttributeError("frozen")

    def __delattr__(self, name):
        raise AttributeError("frozen")


def _freeze(findings):
    return [_Frozen(f) for f in findings]


def _reconcile_partial_label(owner: str, name: str, number: int, partial: bool, token: str) -> None:
    """Add or drop the partial label to match `partial`."""
    if partial:
        github_api.add_labels(owner, name, number, [PARTIAL_LABEL], token, quiet=True)
    else:
        github_api.remove_label(owner, name, number, PARTIAL_LABEL, token, quiet=True)


@dataclass(frozen=True)
class _CheckoutSeen:
    """What the checkout pass came to, what the history still stores where it cleared, what was
    added beside it, the known-malicious packages the project still declares, the paths taken out,
    and the uncommitted work put aside."""
    state: Checkout = Checkout.UNREAD
    detail: CheckoutDetail = CheckoutDetail()
    history: History = History()
    arrivals: Arrivals = Arrivals()
    kept_packages: tuple = ()
    removed: tuple[str, ...] = ()
    preserved: Preserved | None = None


@dataclass(frozen=True)
class _Fix:
    """A prepared fix: branch, applied changes, and leftover findings."""
    base: str
    branch: str
    applied: list
    computed: tuple = ()
    suspicious: list = ()
    findings: list = ()
    advisories: tuple = ()
    manual: tuple = ()
    signed: bool = True
    checkout: _CheckoutSeen = _CheckoutSeen()

    @property
    def partial(self) -> bool:
        return bool(self.manual) or bool(self.computed)


@dataclass(frozen=True)
class _Stopped:
    """A run that prepared no fix: what the base branch came to, and the checkout."""
    state: BaseState
    text: str
    base: str = ""
    checkout: _CheckoutSeen = _CheckoutSeen()


def _malicious_names(findings) -> set:
    """Name the known-malicious packages a manifest declares. Takes the findings. Returns their
    names."""
    return set(manifest.declared_malicious(findings))


def _manifest_changes(wt: Path, findings, names: set[str]) -> list:
    """Drop the known-malicious packages the operator chose from the manifests they were found in.

    Takes the worktree, the findings and the package names. Returns the changes for the branch,
    empty when none was chosen or no manifest declares one.
    """
    rewritten = manifest.drop_dependencies(wt, names, manifest.dropping(findings, names))
    return [remediation.Change("update", rel, "removed a known-malicious dependency")
            for rel in rewritten]


def _committed_under(repo: Path):
    """`committed(path) -> list[str]` for the paths the repository tracks under a path.

    Takes the repository. Returns the check; its answers are relative to the repository.
    """
    def committed(path: Path) -> list[str]:
        rel = _relative(repo, path)
        if rel is None:
            return [str(path)]
        return gitutil.tracked_under(repo, rel)

    return committed


def _relative(repo: Path, path: Path) -> str | None:
    """The path relative to the repository, or None when it is not under it."""
    try:
        return path.resolve().relative_to(repo.resolve()).as_posix()
    except (OSError, ValueError):
        return None


def _lockfile_changes(wt: Path, removed: list[Path]) -> list:
    """The fix branch's record of the lockfiles taken out of it. Takes the worktree and the removed
    lockfiles. Returns one change for each that lay in the worktree."""
    changes = []
    try:
        origin = wt.resolve()
    except OSError:
        return changes
    for path in removed:
        try:
            rel = path.resolve().relative_to(origin)
        except (OSError, ValueError):
            continue
        changes.append(remediation.Change("remove", rel.as_posix()))
    return changes


def _signing_note(fix: "_Fix | None") -> str:
    """Warning when the fix commit is unsigned."""
    if fix is None or fix.signed:
        return ""
    return (f"\n    ⚠ the fix commit on '{getattr(fix, 'branch', FIX_BRANCH)}' is UNSIGNED "
            "(commit signing failed in the "
            "worktree); if this repo enforces signed commits, re-sign it before pushing/merging.")


class _AtPath:
    """A finding viewed at a working-tree path. Evil-merge findings are keyed to a commit."""

    def __init__(self, inner, path: str):
        self._inner = inner
        self.path = path

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _merge_sha(finding) -> str | None:
    if getattr(finding, "vector", None) != "evil-merge":
        return None
    return getattr(finding, "commit_sha", None) or getattr(finding, "path", None)


def _review_identity(finding) -> tuple[str, str]:
    """Name what a confirmed finding is reviewed as. Takes a finding. Returns `("merge", commit)`
    with the full commit for a forged merge, else `("file", path)`."""
    commit = _merge_sha(finding)
    return ("merge", commit) if commit else ("file", finding.path)


def _present_related(repo: Path | None, sha: str | None, paths) -> tuple[str, ...]:
    if repo is None or not sha:
        return ()
    return tuple(p for p in paths if introduced_liveness(repo, sha, p) == PRESENT)


def _related_all_gone(repo: Path | None, sha: str | None, paths) -> bool:
    if repo is None or not sha or not paths:
        return False
    return all(introduced_liveness(repo, sha, p) == GONE for p in paths)


def _untrack_rollback(repo: Path) -> bool:
    """Untrack the rollback store. True if nothing under it is tracked after."""
    gitutil.unstage_cached(repo, ROLLBACK_DIR)
    return not gitutil.tracked_under(repo, ROLLBACK_DIR)


def _manual_for(f0, path: str, repo: Path | None = None) -> "remediation.Manual":
    """Manual-review entry for a confirmed residual."""
    if getattr(f0, "vector", None) == "evil-merge":
        related = getattr(f0, "related_paths", ()) or getattr(f0, "payload_paths", ()) or ()
        files = ", ".join(related) or "see evidence"
        sha = _merge_sha(f0) or path
        live = _present_related(repo, sha, related)
        if live:
            text = (
                f"Worm payload smuggled via this merge COMMIT (files: {files}). "
                f"{', '.join(live)} still carries it in the working tree. "
                "`saw fix` does not change past commits; `saw fix amend` replaces this one."
            )
        elif _related_all_gone(repo, sha, related):
            text = (
                f"Worm payload smuggled via this merge COMMIT (files: {files}); your working tree "
                "no longer carries it. `saw fix` does not change past commits, so this one stays "
                "— as does any clone, fork or tag of it. `saw fix amend` replaces it."
            )
        else:
            text = (
                f"Worm payload smuggled via this merge COMMIT (files: {files}). "
                "Whether those files still carry it could not be established — do not treat the "
                "tree as clean. `saw fix` does not change past commits; `saw fix amend` replaces it."
            )
        return remediation.Manual(
            path, f0.signature_id, "evil-merge", text, getattr(f0, "line", None))
    return remediation.Manual(
        path, f0.signature_id, "residual",
        "Confirmed indicator still present after remediation — review and remove/recover manually.",
        getattr(f0, "line", None))


def _suspicious_only_outcome(label: str, fix: "_Fix") -> str:
    """Outcome when the only findings are heuristic."""
    n = len(fix.suspicious)
    plural = "" if n == 1 else "s"
    return (f"{label}: {n} suspicious (heuristic) finding{plural} — not auto-remediable; "
            "review with `saw scan` (not asserted as malware)") + suspicious_review_lines(fix.suspicious)


def _take_out_arrivals(wt: Path, versions, rollback: Path) -> tuple[list, list[str]]:
    """Remove from the prepared branch each file the operator chose to take out that it holds as it
    was added by one of those commits or a commit after one. Takes the worktree, the
    `(path, blob, ids)` versions and the rollback folder. Returns the changes, and the files git
    could not read there."""
    wanted: list[str] = []
    not_read: list[str] = []
    for path, blob, forms in versions:
        answered, entry = gitutil.entry_at(wt, "HEAD", path)
        if not answered:
            not_read.append(f"every copy of {path}")
            continue
        if entry is None or entry[1] != blob:
            continue
        came_after = delivery.came_after(wt, path, forms)
        if came_after is None:
            not_read.append(f"which copies of {path} came with the malware")
        elif came_after:
            wanted.append(path)
    taken = remediation.remove_paths(wt, wanted, rollback, "added in the same commit as the malware")
    return taken, not_read


def _build_fix(repo: Path, opts, signatures, allowlist, *, base: str | None = None,
               label: str = "", spin: bool = False,
               resolver=None) -> tuple["_Fix | _Stopped", Path | None]:
    """Build the fix in a throwaway worktree. Takes the repo, the scan options, signatures and
    allowlist, the base branch, the label, whether to show progress, and the resolver that asks the
    operator, or None. Returns `(fix or why none was prepared, worktree)`."""
    base = base or gitutil.default_branch(repo)
    baseref = f"origin/{base}" if gitutil.ref_exists(repo, f"origin/{base}") else base
    if not gitutil.ref_exists(repo, baseref):
        return _Stopped(BaseState.ABORTED, "no default branch to build a fix from — skipped",
                        base), None

    wt = scratch.new_dir("the fix worktree", teardown=gitutil.release_worktree(repo))
    branch = choose_fix_branch(
        base,
        exists=lambda n: gitutil.ref_exists(repo, f"origin/{n}"),
        fast_forwardable=lambda n: gitutil.ancestry(repo, f"origin/{n}", baseref) is True)
    if not gitutil.add_worktree(repo, wt, branch, baseref):
        return _Stopped(BaseState.ABORTED, "could not create worktree", base), wt
    rollback = scratch.new_dir("rollback")

    content_sig = remediation.codeloader_content_sig([s for g in signatures.values() for s in g])

    def _scan():
        return scan_target(LocalRepoTarget(wt, str(repo), opts), signatures, allowlist)

    def _is_blocking(f):
        return getattr(f, "confidence", None) == CONFIRMED

    def _blocking(fs):
        return [f for f in fs if _is_blocking(f)]

    def _removable(fs):
        return [f for f in fs if confirmed_for_removal(f)]

    with status(f"scanning {label}…", enabled=spin):
        scan = _scan()
        findings = _freeze(scan.findings)
        advisories = tuple(scan.advisories)

    with status(f"fixing {label}…", enabled=spin):
        lockfile_changes: list = []
        lockfiles_removed: list = []
        applied: list = []
        seen_cl: set = set()
        manual_reviews: dict = {}
        suggested: list = []
        merge_clean: dict = {}
        choose_dependencies = dependency_questions.Chooser(resolver, wt)
        checkout = live.clean_checkout(
            repo, opts, signatures, allowlist,
            scan=scan_target,
            keep=getattr(opts, "keep_dirs", ()) or (),
            lockfile_root=wt,
            base_confirmed=bool(_removable(findings)),
            remove_lockfiles=not installed.lockfile_stays(),
            choose_dependencies=choose_dependencies)
        chosen_dependencies = choose_dependencies(findings)
        if _removable(findings) and not scan.error_besides_unchecked_merges:
            lockfiles_removed = list(
                getattr(checkout.report, "removed_lockfiles", None) or ())
            if not installed.lockfile_stays():
                lockfiles_removed += installed.remove_lockfiles_of(
                    wt, keep=getattr(opts, "keep_dirs", ()) or ())
            lockfile_changes = _lockfile_changes(wt, lockfiles_removed)
        state, detail = checkout_of(checkout)
        history = held.history_holds(repo, checkout.cleared, baseref, signatures, allowlist, opts,
                                     fix_branch=branch)
        if scan.merges_left_unchecked:
            history = replace(history, merges_left_unchecked=scan.merges_left_unchecked)
        seen = _CheckoutSeen(state, detail, history,
            arrivals_for_fix.arrivals_beside(repo, checkout.cleared, findings, signatures,
                                             allowlist, opts, resolver=resolver, baseref=baseref,
                                             fix_branch=branch),
            choose_dependencies.kept(),
            tuple(dict.fromkeys([*checkout.cleared, *lockfiles_removed])), checkout.kept)

        def stopped(text: str) -> tuple[_Stopped, Path]:
            return _Stopped(BaseState.ABORTED, text, base, seen), wt
        if not scan.error_besides_unchecked_merges:
            applied = (lockfile_changes + _manifest_changes(wt, findings, chosen_dependencies)
                       + remediation.apply(wt, remediation.plan(findings), rollback))
            taken_out, not_taken = _take_out_arrivals(wt, seen.arrivals.take_out, rollback)
            applied += taken_out
            if not_taken:
                seen = replace(seen, arrivals=replace(
                    seen.arrivals, unread=seen.arrivals.unread + tuple(not_taken)))
            for f in findings:
                sha = _merge_sha(f)
                if not sha:
                    continue
                for rp in getattr(f, "related_paths", ()):
                    if rp not in merge_clean:
                        blob = gitutil.clean_merge_blob(wt, sha, rp)
                        if blob is not None:
                            merge_clean[rp] = blob
            def _corroborated(f) -> bool:
                return (getattr(f, "category", None) == "code-loader"
                        and getattr(f, "confidence", None) == CONFIRMED)

            for f in sorted(findings, key=lambda x: 0 if _corroborated(x) else 1):
                if f.path in seen_cl:
                    continue
                conf = getattr(f, "confidence", None)
                corroborated = (getattr(f, "category", None) == "code-loader"
                                and conf == CONFIRMED)
                if not corroborated:
                    if conf != HEURISTIC:
                        continue
                    target = Path(wt) / f.path
                    try:
                        text = target.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    if not remediation.has_concealment_seam(text, f.path, content_sig):
                        continue
                disp = remediation.classify_recovery(wt, f, content_sig, merge_clean=merge_clean.get(f.path))
                if isinstance(disp, remediation.Recovery) and \
                        remediation.apply_recovery(wt, disp, rollback, content_sig):
                    seen_cl.add(f.path)
                    applied.append(remediation.Change("recover", disp.path, disp.label))
                elif not corroborated:
                    continue
                elif isinstance(disp, remediation.Suggested):
                    seen_cl.add(f.path)
                    suggested.append(disp)
                elif isinstance(disp, remediation.Manual):
                    manual_reviews[disp.path] = disp
            for f in findings:
                sha = _merge_sha(f)
                if not sha:
                    continue
                removable = confirmed_for_removal(f)
                for rp in getattr(f, "related_paths", ()):
                    if rp in seen_cl:
                        continue
                    if introduced_liveness(wt, sha, rp) != PRESENT:
                        continue
                    disp = remediation.classify_recovery(
                        wt, _AtPath(f, rp), content_sig, merge_clean=merge_clean.get(rp))
                    if removable and isinstance(disp, remediation.Recovery) and \
                            remediation.apply_recovery(wt, disp, rollback, content_sig):
                        seen_cl.add(rp)
                        applied.append(remediation.Change("recover", disp.path, disp.label))
                    elif isinstance(disp, remediation.Suggested):
                        seen_cl.add(rp)
                        suggested.append(disp)
                    elif isinstance(disp, remediation.Manual):
                        manual_reviews[rp] = disp

            rescan = _scan()
            auto = []
            if not rescan.error_besides_unchecked_merges:
                auto = [f for f in _blocking(_freeze(rescan.findings)) if remediation.is_auto_fixable(f)]
            if auto:
                applied += remediation.remove_residual(wt, auto, rollback)
            if not _untrack_rollback(wt):
                return stopped(f"ABORTED — could not untrack {ROLLBACK_DIR}/ (would commit backups)")

            signed = True
            if applied:
                if not gitutil.stage_all(wt):
                    return stopped("ABORTED — could not stage the fix (git add failed)")
                commit = gitutil.commit_fix(wt, "security: auto-remediate worm indicators\n\n"
                                            + "\n".join(f"- {c.action}: {c.path}" for c in applied))
                if not commit.committed:
                    return stopped("ABORTED — could not commit the fix (git commit failed)")
                signed = commit.signed

            computed: list = []
            for disp in suggested:
                if remediation.apply_suggested(wt, disp, rollback, content_sig):
                    computed.append(disp)
                else:
                    manual_reviews[disp.path] = remediation.Manual(
                        disp.path, disp.signature_id, disp.reason,
                        "A computed payload strip could not be re-proved against the file on disk — "
                        "review and remove the payload manually.", disp.line)
            if computed:
                if not gitutil.stage_all(wt):
                    return stopped("ABORTED — could not stage the computed strip (git add failed)")
                commit = gitutil.commit_fix(
                    wt, "security: computed payload strip — REVIEW REQUIRED (not git-corroborated)\n\n"
                    + "\n".join(f"- strip-computed: {d.path}" for d in computed))
                if not commit.committed:
                    return stopped("ABORTED — could not commit the computed strip (git commit failed)")
                signed = signed and commit.signed
        else:
            signed = True
            computed: list = []

        done = _scan()
        fs = _freeze(done.findings)
        residual = _blocking(fs)
        suspicious = [f for f in fs if not _is_blocking(f)]
        manual: list = []
        have: set[tuple[str, str]] = set()
        for identity in sorted({_review_identity(f) for f in residual}, key=lambda i: (i[1], i[0])):
            kind, location = identity
            m = manual_reviews.get(location) if kind == "file" else None
            if m is None:
                f0 = next(f for f in residual if _review_identity(f) == identity)
                m = _manual_for(f0, location, repo=wt)
            manual.append(m)
            have.add(identity)
        for f in findings:
            if getattr(f, "confidence", None) != CONFIRMED or not _merge_sha(f):
                continue
            identity = _review_identity(f)
            if identity in have:
                continue
            manual.append(_manual_for(f, identity[1], repo=wt))
            have.add(identity)

        if not applied and not computed:
            if residual:
                return _Fix(base, branch, [], (), suspicious, findings, advisories, tuple(manual),
                            checkout=seen), wt
            if suspicious:
                return _Fix(base, branch, [], (), suspicious, findings, advisories, (),
                            checkout=seen), wt
            if scan.error_besides_unchecked_merges or done.error_besides_unchecked_merges:
                return stopped("ABORTED — scan did not finish")
            if seen.arrivals.undecided:
                text = f"'{base}' has no confirmed finding left"
            elif seen.state is Checkout.CLEAN:
                text = f"'{base}' already clean — nothing to fix"
            else:
                text = f"'{base}' is clean"
            return _Stopped(BaseState.NOTHING_TO_FIX, text, base, seen), wt
    return _Fix(base, branch, applied, tuple(computed), suspicious, findings, advisories, tuple(manual),
                signed=signed, checkout=seen), wt


def _left(fix: _Fix) -> tuple[str, ...]:
    """The review lines a prepared fix already shows. Takes the fix. Returns each non-empty line."""
    text = "\n".join(part for part in (
        computed_review_lines(fix.computed), manual_review_lines(fix.manual),
        suspicious_review_lines(fix.suspicious)) if part)
    return tuple(line.strip() for line in text.splitlines() if line.strip())


def _verdict(repository: str, base_fix: BaseFix, checkout: _CheckoutSeen, *,
             review: tuple[str, ...] = ()) -> FixVerdict:
    preserved = checkout.preserved if checkout.preserved is not None else Preserved()
    return FixVerdict(repository, base_fix, checkout.state, checkout.history, checkout.detail,
                      checkout.arrivals, checkout.kept_packages, checkout.removed, preserved, review)


def _stopped_verdict(label: str, stop: _Stopped) -> FixVerdict:
    return _verdict(label, BaseFix(stop.state, f"{label}: {stop.text}", stop.base), stop.checkout)


def _blocked_by(manual) -> tuple[str, ...]:
    """Name the kinds of confirmed finding left for a person. Takes the manual-review entries.
    Returns `file` for a file left for a person and `history` for a forged merge in history,
    sorted."""
    return tuple(sorted({"history" if m.reason == "evil-merge" else "file" for m in manual}))


def _not_fixed(label: str, fix: _Fix, text: str, *, published: bool, remediation: str = "",
               cause: str = "") -> FixVerdict:
    """The verdict when nothing was auto-fixable: heuristic findings only, or confirmed ones that
    need a person."""
    state = BaseState.MANUAL if fix.manual else BaseState.SUSPICIOUS_ONLY
    return _verdict(label, BaseFix(state, text, fix.base, published=published,
                                   remediation=remediation, cause=cause,
                                   blocked_by=_blocked_by(fix.manual)), fix.checkout,
                    review=_left(fix))


def _remediation_of(res) -> tuple[str, str]:
    """Name what a submission came to and why. Takes the submission result. Returns the
    remediation and its cause."""
    if res.kind in ("pr", "fork-pr") and res.number is not None:
        return res.kind, ""
    if res.kind == "floor":
        reached = "patch" if res.patch_path else "issue" if res.issue_note else "failed"
        return reached, res.push_reason or "unknown"
    if res.kind in ("pr-create-failed", "fork-pr-create-failed"):
        return "failed", res.pr_reason or "unknown"
    return "failed", res.kind


def _prepared_state(fix: _Fix) -> BaseState:
    return BaseState.PARTIAL if fix.partial else BaseState.PREPARED


def prepare_fix(repo: Path, opts, signatures, allowlist, *, base: str | None = None,
                spin: bool = False, resolver=None) -> FixVerdict:
    """Prepare the fix on a local branch and stop. No push, no PR."""
    slug = gitutil.origin_slug(repo) or str(repo).replace(str(Path.home()), "~")
    fix, wt = _build_fix(repo, opts, signatures, allowlist, base=base, label=slug, spin=spin,
                         resolver=resolver)
    try:
        if isinstance(fix, _Stopped):
            return _stopped_verdict(slug, fix)
        if not fix.applied and not fix.computed:
            if not fix.manual:
                return _not_fixed(slug, fix, _suspicious_only_outcome(slug, fix), published=False)
            return _not_fixed(slug, fix, (
                f"{slug}: ABORTED — nothing auto-fixable; {len(fix.manual)} confirmed finding(s) "
                "need manual review") + manual_review_lines(fix.manual)
                + suspicious_review_lines(fix.suspicious), published=False)
        if fix.partial:
            prepared = len(fix.applied) + len(fix.computed)
            need = ([f"{len(fix.computed)} computed strip(s) need review before merge"] if fix.computed else []) \
                + ([f"{len(fix.manual)} confirmed finding(s) still need manual review"] if fix.manual else [])
            text = ((f"{slug}: PARTIAL — prepared {prepared} change(s) on '{fix.branch}', "
                     f"but {' and '.join(need)} (`git -C {repo} diff {fix.base}...{fix.branch}`)"
                     ) + _signing_note(fix) + computed_review_lines(fix.computed)
                    + manual_review_lines(fix.manual))
        else:
            text = ((f"{slug}: prepared {len(fix.applied)} change(s) on '{fix.branch}' — review "
                     f"`git -C {repo} diff {fix.base}...{fix.branch}`, then `saw fix --pr` to open a PR"
                     ) + _signing_note(fix))
        return _verdict(slug, BaseFix(_prepared_state(fix), text, fix.base, fix.branch),
                        fix.checkout, review=_left(fix))
    finally:
        if wt:
            gitutil.remove_worktree(repo, wt)


def submit_fix_pr(repo: Path, opts, signatures, allowlist, token: str,
                  patches_dir: Path | None = None, *, base: str | None = None,
                  spin: bool = False, resolver=None) -> FixVerdict:
    """Push the fix branch and open or update one PR."""
    slug = gitutil.origin_slug(repo)
    if not slug:
        return _submit_without_origin(repo, opts, signatures, allowlist, base=base, spin=spin,
                                      resolver=resolver)

    owner, name = slug.split("/", 1)
    gitutil.fetch(repo, "origin", gitutil.default_branch(repo))
    fix, wt = _build_fix(repo, opts, signatures, allowlist, base=base, label=slug, spin=spin,
                         resolver=resolver)
    try:
        if isinstance(fix, _Stopped):
            return _stopped_verdict(slug, fix)
        if not fix.applied and not fix.computed:
            if not fix.manual:
                return _not_fixed(slug, fix, _suspicious_only_outcome(slug, fix), published=True)
            with status(f"filing manual-review issue for {slug}…", enabled=spin):
                issue = proposal.file_dedup_issue(owner, name,
                                                  _issue_spec(owner, name, fix.findings), token)
            note = f"; {issue}" if issue else ""
            return _not_fixed(slug, fix, (
                f"{slug}: ABORTED — nothing auto-fixable; {len(fix.manual)} confirmed finding(s) "
                f"need manual review{note}") + manual_review_lines(fix.manual)
                + suspicious_review_lines(fix.suspicious), published=True,
                remediation="issue" if issue else "failed",
                cause="needs-manual-review" if issue else "issue-not-filed")
        base = fix.base

        with status(f"opening PR for {slug}…", enabled=spin):
            partial = fix.partial
            title = ("security: PARTIAL auto-remediation — manual review required" if partial
                     else "security: auto-remediate worm indicators")
            body = _pr_body(slug, fix.applied, computed=fix.computed,
                            suspicious=fix.suspicious, manual=fix.manual,
                            findings=fix.findings, advisories=fix.advisories, base=base)
            res = proposal.submit_change_pr(wt, slug, base, branch=fix.branch, title=title,
                                            body=body, token=token,
                                            issue=_issue_spec(owner, name, fix.findings),
                                            patches_dir=patches_dir)
            opened = res.number is not None and res.kind in ("pr", "fork-pr")
            if opened:
                _reconcile_partial_label(owner, name, res.number, partial, token)
            text = (_render_submit(res, slug=slug, base=base, partial=partial, branch=fix.branch)
                    + passed_over_lines(slug=slug, base=base, branch=fix.branch))
        state = (BaseState.PR_FAILED if not opened
                 else BaseState.PARTIAL if partial else BaseState.PR_OPENED)
        remediation, cause = _remediation_of(res)
        return _verdict(slug, BaseFix(
            state, text + _signing_note(fix) + computed_review_lines(fix.computed)
            + manual_review_lines(fix.manual), base, fix.branch,
            pull_request=res.number if opened else None, published=True,
            remediation=remediation, cause=cause,
            pull_request_url=res.url if opened else ""), fix.checkout, review=_left(fix))
    finally:
        if wt:
            gitutil.remove_worktree(repo, wt)


def _submit_without_origin(repo: Path, opts, signatures, allowlist, *, base: str | None,
                           spin: bool, resolver=None) -> FixVerdict:
    """`saw fix --pr` in a repository with no GitHub origin: prepare the branch and say so."""
    label = str(repo).replace(str(Path.home()), "~")
    fix, wt = _build_fix(repo, opts, signatures, allowlist, base=base, label=label, spin=spin,
                         resolver=resolver)
    try:
        if isinstance(fix, _Stopped):
            return _stopped_verdict(label, fix)
        if not fix.applied and not fix.computed:
            if not fix.manual:
                return _not_fixed(label, fix, _suspicious_only_outcome(label, fix), published=True)
            return _not_fixed(label, fix, (
                f"{label}: ABORTED — nothing auto-fixable; {len(fix.manual)} confirmed finding(s) "
                "need manual review (no GitHub origin — cannot file an issue)"
                ) + manual_review_lines(fix.manual) + suspicious_review_lines(fix.suspicious),
                published=True)
        text = (f"{label}: no GitHub origin — prepared on '{fix.branch}'; add a remote and push "
                "to open a PR" + (PARTIAL_MARK if fix.partial else "")
                + _signing_note(fix) + computed_review_lines(fix.computed)
                + manual_review_lines(fix.manual))
        return _verdict(label, BaseFix(_prepared_state(fix), text, fix.base, fix.branch,
                                       published=True), fix.checkout, review=_left(fix))
    finally:
        if wt:
            gitutil.remove_worktree(repo, wt)
