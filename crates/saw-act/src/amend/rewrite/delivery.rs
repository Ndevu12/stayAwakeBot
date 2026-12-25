//! The delivery of a rewritten history: each moved branch pushed, what the push leaves reachable
//! named, the branches whose push failed put back and the arrival records brought up to date.

use std::collections::BTreeSet;

use saw_git::history::GitRepo;
use saw_git::own_view::OwnView;
use saw_git::remote::{GithubToken, fetch_refs};
use saw_git::write::amend::restore_branches;
use saw_model::fix_report::amend_outcome::{AmendOutcome, BranchResult, DETAIL_ROOM, Reason, amended, names_that_fit};
use saw_model::fix_report::cause::Cause;
use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::arrivals::held_after;
use super::committer::keeps_the_address_private;
use super::moves::ReadyToDeliver;
use super::plan_state::short;
use crate::amend::branch_delivery::{PushFrom, force_update_branch, survivors};
use crate::amend::history::partly_read_reasons;
use crate::amend::plan::{PlanRepo, path_at, refs_still_reaching};
use crate::fix::arrival_decisions::{Decision, KEEP_DECISION, keep_decisions, read_decisions};
use crate::fix::arrival_questions::{remapped, remapped_decisions, still_to_ask};
use crate::fix::arrival_record::keep_only;
use crate::remediation::preserve::BRANCH_PREFIX;

/// What pushing the moved branches came to: each branch's result, those to put back and the saved work cleaned here.
struct Pushed {
    results: Vec<BranchResult>,
    failed: Vec<String>,
    cleaned_here: Vec<String>,
}

/// Push each moved branch in the order it moved, cleaning here a saved-work branch the remote never had.
fn push_moved(from: &PushFrom<'_>, ready: &ReadyToDeliver) -> Pushed {
    let sha12 = short(&ready.oldest);
    let noreply = keeps_the_address_private(&ready.committer.1);
    let mut pushed = Pushed { results: Vec::new(), failed: Vec::new(), cleaned_here: Vec::new() };
    for branch in ready.deliverable.iter().map(|head| &head.name).filter(|name| ready.moved.contains_key(*name)) {
        let lease = ready.leases.get(branch).cloned().flatten();
        if branch.starts_with(BRANCH_PREFIX) && lease.as_deref().is_none_or(str::is_empty) {
            pushed.cleaned_here.push(branch.clone());
            continue;
        }
        let result = force_update_branch(from, branch, lease.as_deref(), &sha12, noreply);
        let unconfirmed = result.reason.as_ref().is_some_and(|reason| reason.cause == Cause::PushNotConfirmed);
        if !result.force_updated && !unconfirmed {
            pushed.failed.push(branch.clone());
        }
        pushed.results.push(result);
    }
    pushed
}

/// Join paths sorted as text.
fn joined(paths: &[&SurrogateText]) -> String {
    let mut names: Vec<String> = paths.iter().map(|path| path.with_surrogates_replaced()).collect();
    names.sort();
    names.join(", ")
}

/// Deliver the rewritten branches and say what the delivery came to.
pub fn deliver(from: &PushFrom<'_>, environment: &Environment, display: &str, ready: ReadyToDeliver) -> AmendOutcome {
    let pushed = push_moved(from, &ready);
    let mut olds = ready.delivered_infected.clone();
    olds.sort();
    let mut reasons = survivors(from, &olds);
    let token = from.token.map(|token| GithubToken::new(token.to_string()));
    if let Err(reason) = fetch_refs(from.git, from.scratch, from.cloner, from.repo, token.as_ref()) {
        reasons.push(Reason::with(Cause::RemoteCopyNotRefreshed, &reason, ""));
    }
    let objects = GitRepo::new(from.repo, from.git, None);
    let view = OwnView::new(from.git, None, from.repo);
    let plan_repo = PlanRepo::new(from.git, from.repo, &objects, &view);
    let mut unconfirmed = ready.unconfirmed.clone();
    let (reaching, unread_refs) = refs_still_reaching(&plan_repo, &ready.reported_oids, &ready.delivered_tips);
    unconfirmed.extend(unread_refs);
    if !reaching.is_empty() {
        reasons.push(Reason::with(Cause::PayloadReachableFromOtherRefs, &names_that_fit(&reaching, DETAIL_ROOM), ""));
    }
    if ready.cut_at > 0 {
        reasons.push(Reason::with(Cause::PastCommitsReadInPart, &ready.cut_at.to_string(), ""));
    }
    reasons.extend(partly_read_reasons(&ready.partly_read, &ready.runnable, &ready.found_at, ready.submodules));
    let (arrived_elsewhere, unread_arrived) = refs_still_reaching(&plan_repo, &ready.arrived_oids, &ready.delivered_tips);
    unconfirmed.extend(unread_arrived);
    let arrived: Vec<String> = ready.arrived_on.iter().chain(&arrived_elsewhere).cloned().collect::<BTreeSet<_>>().into_iter().collect();
    if !arrived.is_empty() {
        reasons.push(Reason::with(Cause::ArrivedCopiesRemain, &names_that_fit(&arrived, DETAIL_ROOM), ""));
    }
    let mut delivered_sub = Vec::new();
    for path in &ready.substitute_paths {
        let held: Vec<Option<bool>> = ready.delivered_tips.iter().map(|tip| path_at(&objects, tip, path)).collect();
        if held.contains(&Some(true)) {
            delivered_sub.push(path);
        } else if held.contains(&None) {
            unconfirmed.push(format!("the rewritten {}", path.with_surrogates_replaced()));
        }
    }
    if !unconfirmed.is_empty() {
        reasons.push(Reason::with(Cause::RemovalNotConfirmed, &names_that_fit(&unconfirmed, DETAIL_ROOM), ""));
    }
    let mut leading = Vec::new();
    if !ready.unhandled.is_empty() {
        let mut unhandled = ready.unhandled.clone();
        unhandled.sort();
        leading.push(Reason::with(Cause::PayloadNeedsManualRecovery, &unhandled.len().to_string(), &unhandled.join(", ")));
    }
    leading.extend(ready.leading_reasons.iter().cloned());
    let recovered: Vec<&SurrogateText> = ready.recovered_paths.iter().collect();
    let (supplied, restored): (Vec<&SurrogateText>, Vec<&SurrogateText>) = delivered_sub.into_iter().partition(|path| ready.supply_paths.contains(*path));
    for (cause, paths) in [(Cause::FileRestoredFromAParent, recovered), (Cause::FileRestoredToACleanVersion, restored), (Cause::FileReplacedWithSuppliedContent, supplied)] {
        if !paths.is_empty() {
            leading.push(Reason::with(cause, &joined(&paths), ""));
        }
    }
    leading.extend(reasons);
    let mut reasons = leading;
    if !pushed.cleaned_here.is_empty() {
        reasons.push(Reason::with(Cause::SavedWorkCleanedHere, &pushed.cleaned_here.join(", "), ""));
    }
    if ready.committer != ready.configured {
        reasons.push(Reason::with(Cause::CommittedUnderNoreply, &format!("{} <{}>", ready.committer.0, ready.committer.1), ""));
    }
    if ready.signature_owed_but_unavailable {
        reasons.push(Reason::bare(Cause::ReplacementsUnsigned));
    }
    if ready.authors_changed > 0 {
        reasons.push(Reason::with(Cause::AuthorsWrittenAnotherWay, &ready.authors_changed.to_string(), ""));
    }
    let mut recovery = String::new();
    if !pushed.failed.is_empty() {
        let unrestored = restore_branches(from.git, from.scratch, from.repo, &ready.deliverable, &ready.moved, &pushed.failed, &ready.keep, Some(&ready.held_before));
        if !unrestored.is_empty() {
            reasons.insert(0, Reason::with(Cause::LeftPartWay, &unrestored.join(", "), ""));
            recovery = ready.captured.as_ref().map(|path| path.display().to_string()).unwrap_or_default();
        }
    }
    let held_now = held_after(&plan_repo, &objects, &view);
    for (record, remaining) in &ready.recorded {
        let _ = keep_only(record, &still_to_ask(&remapped(remaining, &ready.mapping), &BTreeSet::new(), &*held_now));
    }
    if ready.decided.is_some() {
        let (decided_now, read_now) = read_decisions(environment, from.slug);
        let kept_now: Vec<Decision> =
            remapped_decisions(&decided_now, &ready.mapping).into_iter().filter(|decided| decided.decision == KEEP_DECISION || held_now(&decided.forms, &decided.path, &decided.blob)).collect();
        if !(read_now && keep_decisions(environment, from.slug, &kept_now)) {
            reasons.push(Reason::with(Cause::ArrivalsAnswersNotSaved, &decided_now.len().to_string(), ""));
        }
    }
    let mut removed = ready.removed.clone();
    removed.sort();
    let branches: Vec<BranchResult> = pushed.results.into_iter().chain(ready.isolated).collect();
    let outcome = amended(display, &ready.label, branches, reasons.clone(), removed.clone(), &recovery).unwrap_or_else(|_| {
        let mut untouched = AmendOutcome::new(display, false, Vec::new()).expect("an outcome that is not completed");
        untouched.commit = ready.label.clone();
        untouched.reasons = reasons;
        untouched.removed = removed;
        untouched.recovery = recovery.clone();
        untouched
    });
    outcome.with_reasons(ready.added_reasons)
}
