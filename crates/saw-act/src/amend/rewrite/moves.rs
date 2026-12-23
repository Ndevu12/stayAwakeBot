//! The local end of the rewrite: each checkout holding a branch checked, the old history captured,
//! the unanswered arrivals recorded and the branches moved, ready for delivery.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use saw_git::working_tree::changes_in_the_way::changes_in_the_way;
use saw_git::working_tree::prepared_move::HeldBefore;
use saw_git::write::amend::{BranchHead, checkout_holding, is_dirty, point_branches};
use saw_git::write::capture::capture_bundle;
use saw_model::fix_report::amend_outcome::{BranchResult, DETAIL_ROOM, Reason, names_that_fit};
use saw_model::fix_report::cause::Cause;
use saw_model::fix_report::questions::DeliveryQuestion;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::Rewritten;
use super::arrivals::SettledArrivals;
use super::past::History;
use super::plan_state::{At, Plan, short, supply_refusals};
use super::rebuilt::Rebuilt;
use crate::amend::history::same_checkout;
use crate::amend::plan::{Holders, delivered_removals};
use crate::fix::arrival_decisions::Decision;
use crate::fix::arrival_questions::remapped;
use crate::fix::arrival_record::{Record, write};
use crate::fix::record_files::state_dir;

/// Where delivery begins: the branches moved locally and everything the delivered outcome reports.
pub struct ReadyToDeliver {
    /// Each moved branch with its rewritten tip.
    pub moved: BTreeMap<String, String>,
    pub deliverable: Vec<BranchHead>,
    /// The branches set aside before the move, each with why.
    pub isolated: Vec<BranchResult>,
    pub leases: BTreeMap<String, Option<String>>,
    pub oldest: String,
    /// The outcome's commit label: the oldest replaced commit, or how many from it.
    pub label: String,
    pub delivered_infected: Vec<String>,
    pub delivered_tips: Vec<String>,
    pub committer: (String, String),
    pub configured: (String, String),
    pub signature_owed_but_unavailable: bool,
    /// How many delivered commits name their author another way than the original does.
    pub authors_changed: usize,
    pub keep: BTreeMap<String, BTreeSet<Vec<u8>>>,
    pub held_before: BTreeMap<String, HeldBefore>,
    pub captured: Option<PathBuf>,
    /// The objects whose reach after delivery is reported: the payload, the versions taken out and those other refs held.
    pub reported_oids: BTreeSet<String>,
    pub arrived_oids: BTreeSet<String>,
    pub arrived_on: Vec<String>,
    pub unconfirmed: Vec<String>,
    pub cut_at: usize,
    pub partly_read: BTreeSet<String>,
    pub runnable: BTreeSet<String>,
    pub found_at: BTreeSet<String>,
    pub submodules: usize,
    pub substitute_paths: Vec<SurrogateText>,
    pub supply_paths: BTreeSet<SurrogateText>,
    pub recovered_paths: BTreeSet<SurrogateText>,
    /// The reasons reported first: the arrivals, then refused supplies.
    pub leading_reasons: Vec<Reason>,
    pub unhandled: Vec<String>,
    pub recorded: Vec<(Record, Vec<DeliveryQuestion>)>,
    pub decided: Option<Vec<Decision>>,
    pub mapping: BTreeMap<String, String>,
    pub removed: Vec<String>,
    /// Reasons a later pass adds to the delivered outcome.
    pub added_reasons: Vec<Reason>,
}

/// Find where the objects a replacement orphans are captured before any ref moves.
fn capture_path(at: &At<'_, '_, '_>, sha12: &str) -> PathBuf {
    state_dir(at.run.environment, at.run.slug).join(sha12).join("capture.bundle")
}

#[allow(clippy::result_large_err)]
/// Each checkout's work kept across the move, or a refusal when a checkout holding a branch has changes in the way.
fn kept_work(at: &At<'_, '_, '_>, plan: &Plan<'_>, rebuilt: &Rebuilt) -> Result<BTreeMap<String, BTreeSet<Vec<u8>>>, Rewritten> {
    let (run, display) = (at.run, at.run.display);
    let refuse = |detail: &str| Rewritten::Refused(plan.refuse(display, Cause::WorkingTreeNotClean, detail));
    let mut keep = BTreeMap::new();
    for (name, tip, _) in &rebuilt.deliverable {
        let holder = checkout_holding(run.git, run.repo, name).map_err(|_| refuse(""))?;
        let Some(holder) = holder else { continue };
        if run.keep_operator_changes && same_checkout(&holder, run.repo) {
            let place = run.scratch.new_dir("repositories to compare files in", None).map_err(|_| refuse(""))?;
            let in_way = changes_in_the_way(run.git, &holder, &rebuilt.new_tips[tip], &place);
            run.scratch.release_path(&place);
            let Some(in_way) = in_way else { return Err(refuse("")) };
            if !in_way.blocking.is_empty() {
                let blocking: Vec<String> = in_way.blocking.iter().take(3).map(|path| String::from_utf8_lossy(path).into_owned()).collect();
                return Err(refuse(&blocking.join(", ")));
            }
            keep.insert(name.clone(), in_way.carryable.into_iter().chain(in_way.already).collect());
        } else if is_dirty(run.git, run.scratch, &holder) {
            return Err(refuse(""));
        }
    }
    Ok(keep)
}

/// Capture the old history, record the unanswered arrivals and move every deliverable branch: the seam where delivery begins.
pub fn move_branches(at: &At<'_, '_, '_>, mut plan: Plan<'_>, history: History<'_>, settled: SettledArrivals, rebuilt: Rebuilt) -> Rewritten {
    let (run, display) = (at.run, at.run.display);
    let keep = match kept_work(at, &plan, &rebuilt) {
        Ok(keep) => keep,
        Err(refusal) => return refusal,
    };
    let oldest = rebuilt.checked.oldest.clone();
    let orphaned: Vec<(String, String)> = rebuilt.deliverable.iter().map(|(_, tip, _)| (tip.clone(), rebuilt.new_tips[tip].clone())).collect();
    let destination = capture_path(at, &short(&oldest));
    let captured = capture_bundle(run.git, run.scratch, run.repo, &orphaned, &destination);
    if !captured.ok() {
        return Rewritten::Refused(plan.refuse(display, Cause::CaptureFailed, &captured.reason));
    }
    let folder = destination.parent().map(PathBuf::from).unwrap_or_default();
    if !settled.to_record.is_empty() && write(&folder, &remapped(&settled.to_record, &rebuilt.rebuild.mapping)).is_none() {
        for reason in plan.arrival_reasons.iter_mut().filter(|reason| reason.cause == Cause::ArrivalsUndecided) {
            reason.cause = Cause::ArrivalsNotRecorded;
        }
    }
    let heads: Vec<BranchHead> = rebuilt.deliverable.iter().map(|(name, tip, expected)| BranchHead { name: name.clone(), replayed_tip: tip.clone(), expected: expected.clone() }).collect();
    let mut held_before = BTreeMap::new();
    let recovery = captured.path.as_ref().map(|path| path.display().to_string()).unwrap_or_default();
    let moved = match point_branches(run.git, run.scratch, run.repo, &heads, &rebuilt.new_tips, &keep, Some(&mut held_before)) {
        Err(unwound) => return Rewritten::Refused(plan.refusal(display, Reason::with(Cause::LeftPartWay, &unwound.unrestored.join(", "), ""), &recovery, Vec::new())),
        Ok(None) => return Rewritten::Refused(plan.refuse(display, Cause::ReplayFailed, &heads.iter().map(|head| head.name.as_str()).collect::<Vec<_>>().join(", "))),
        Ok(Some(moved)) => moved,
    };
    Rewritten::Ready(Box::new(ready(plan, history, settled, rebuilt, ReadyParts { moved, heads, keep, held_before, captured: captured.path })))
}

/// The local results `ready` gathers besides the plan.
struct ReadyParts {
    moved: BTreeMap<String, String>,
    heads: Vec<BranchHead>,
    keep: BTreeMap<String, BTreeSet<Vec<u8>>>,
    held_before: BTreeMap<String, HeldBefore>,
    captured: Option<PathBuf>,
}

/// Gather what delivery reports into the seam.
fn ready(plan: Plan<'_>, history: History<'_>, settled: SettledArrivals, rebuilt: Rebuilt, parts: ReadyParts) -> ReadyToDeliver {
    let payloads = &history.payloads;
    let arrived = settled.arrived(&plan);
    let mut placed: Holders = plan.merge_taken.holders.clone();
    placed.extend(settled.taken.holders.clone());
    placed.retain(|path, _| arrived.get(path).is_none_or(|blob| !rebuilt.checked.unplaced.contains(&(path.clone(), blob.clone()))));
    for ((path, _), commits) in &payloads.take_out {
        placed.entry(path.clone()).or_default().extend(commits.iter().cloned());
    }
    let mut holders = plan.removals.holders.clone();
    holders.extend(placed);
    let removed: Vec<String> = delivered_removals(&rebuilt.replacements, &rebuilt.delivered_reach, &holders, Some(&plan.purge_holders)).iter().map(SurrogateText::with_surrogates_replaced).collect();
    let touched = rebuilt.delivered_infected.len();
    let oldest = rebuilt.checked.oldest.clone();
    let label = if touched == 1 { short(&oldest) } else { format!("{touched} commits from {}", short(&oldest)) };
    let mut reported_oids = rebuilt.checked.malicious_oids.clone();
    reported_oids.extend(payloads.take_out.keys().map(|(_, oid)| oid.clone()));
    reported_oids.extend(payloads.on_other_refs.iter().cloned());
    let mut partly_read = payloads.partly_read.clone();
    partly_read.extend(rebuilt.rewritten_partly.0.iter().cloned());
    let mut runnable = payloads.runnable.clone();
    runnable.extend(rebuilt.rewritten_partly.1.iter().cloned());
    let found_at = payloads.confirmed.iter().chain(&history.decided).map(|(path, _)| path.with_surrogates_replaced()).collect();
    let mut leading_reasons = plan.arrival_reasons.clone();
    leading_reasons.extend(supply_refusals(&plan.rejected_supply));
    if !rebuilt.copies_left.is_empty() {
        leading_reasons.push(Reason::with(Cause::SameContentRemains, &names_that_fit(&rebuilt.copies_left, DETAIL_ROOM), ""));
    }
    ReadyToDeliver {
        moved: parts.moved,
        deliverable: parts.heads,
        isolated: rebuilt.isolated,
        leases: rebuilt.checked.leases,
        label,
        oldest,
        delivered_infected: rebuilt.delivered_infected,
        delivered_tips: rebuilt.deliverable.iter().map(|(_, tip, _)| rebuilt.new_tips[tip].clone()).collect(),
        committer: rebuilt.checked.committer,
        configured: rebuilt.checked.configured,
        signature_owed_but_unavailable: rebuilt.checked.signing.signature_owed_but_unavailable(),
        authors_changed: rebuilt.author_changed.intersection(&rebuilt.delivered_reach).count(),
        keep: parts.keep,
        held_before: parts.held_before,
        captured: parts.captured,
        reported_oids,
        arrived_oids: rebuilt.checked.arrived_oids,
        arrived_on: rebuilt.arrived_on,
        unconfirmed: rebuilt.checked.unconfirmed,
        cut_at: payloads.cut_at,
        partly_read,
        runnable,
        found_at,
        submodules: payloads.submodules,
        substitute_paths: plan.substitutes.by_path.keys().cloned().collect(),
        supply_paths: plan.supply_paths,
        recovered_paths: rebuilt.recovered_paths,
        leading_reasons,
        unhandled: plan.unhandled,
        recorded: settled.recorded,
        decided: settled.decided,
        mapping: rebuilt.rebuild.mapping,
        removed,
        added_reasons: Vec::new(),
    }
}
