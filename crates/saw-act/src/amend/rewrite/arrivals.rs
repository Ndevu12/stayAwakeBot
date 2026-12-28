//! The files each delivery added beside a payload, put to the operator in amend with those an
//! earlier run recorded, and the ones taken out scheduled for the rewrite.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use saw_model::fix_report::amend_outcome::{DETAIL_ROOM, Reason, names_that_fit};
use saw_model::fix_report::cause::Cause;
use saw_model::fix_report::questions::DeliveryQuestion;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::past::History;
use super::plan_state::{At, Plan};
use crate::amend::plan::{PlanRepo, Removals, Scheduled, Stop, foreign_history, register_blob_removal};
use crate::fix::arrival_decisions::{DECIDED_NAME, Decision, KEEP_DECISION, TAKE_OUT_DECISION, add_decisions, read_decisions};
use crate::fix::arrival_questions::{ASKED_PER_RUN, AddedBy, FileVersion, Settled, decisions, from_records, settle, standing, still_to_ask, with_mentions, without};
use crate::fix::arrival_record::{Record, keep_only, read_all};
use crate::fix::arrivals_beside::questions_from_history;
use crate::fix::arrivals_for_fix::ArrivalAnswers;
use crate::fix::record_files::state_dir;
use saw_git::history::GitRepo;
use saw_git::history::deliveries::is_ancestor;
use saw_git::own_view::OwnView;
use saw_git::history_tips::branches::branches_carrying;

/// What became of the files added beside the payloads: those taken out with the commits holding
/// each, the questions to record, the reasons to report, and what earlier runs kept.
#[derive(Default)]
pub struct SettledArrivals {
    pub taken: Removals,
    pub forms: BTreeMap<FileVersion, Vec<String>>,
    pub to_record: Vec<DeliveryQuestion>,
    pub recorded: Vec<(Record, Vec<DeliveryQuestion>)>,
    /// The decisions earlier runs kept, None when they could not be read.
    pub decided: Option<Vec<Decision>>,
}

impl SettledArrivals {
    /// Each arrived file taken out, by path, those of blocked merges first.
    pub fn arrived(&self, plan: &Plan<'_>) -> BTreeMap<SurrogateText, String> {
        let mut arrived = plan.merge_taken.blobs.clone();
        arrived.extend(self.taken.blobs.iter().map(|(path, blob)| (path.clone(), blob.clone())));
        arrived
    }

    /// Tell whether no arrived file is taken out.
    pub fn arrived_is_empty(&self, plan: &Plan<'_>) -> bool {
        self.arrived(plan).is_empty()
    }
}

/// Tells whether history after a delivery, by its ids, still holds a file at a blob.
pub type HeldCheck<'c> = Box<dyn Fn(&[String], &SurrogateText, &str) -> bool + 'c>;

/// Build the check of whether history after a delivery still holds a file: yes when git could not tell.
pub fn held_since_delivery<'c>(at: &'c At<'_, '_, '_>) -> HeldCheck<'c> {
    held_after(at.plan_repo, at.objects, at.view)
}

/// The same check over the repository's objects, its own view and its plan reads.
pub fn held_after<'c>(plan_repo: &'c PlanRepo<'c>, objects: &'c GitRepo<'c>, view: &'c OwnView<'c>) -> HeldCheck<'c> {
    let holders: RefCell<BTreeMap<FileVersion, Option<Vec<String>>>> = RefCell::new(BTreeMap::new());
    let reached: RefCell<BTreeMap<String, Option<bool>>> = RefCell::new(BTreeMap::new());
    Box::new(move |forms: &[String], path: &SurrogateText, blob: &str| {
        let key = (path.clone(), blob.to_string());
        let found = holders.borrow_mut().entry(key).or_insert_with(|| foreign_history(plan_repo, path, blob).ok().flatten().map(|(_, foreign)| foreign)).clone();
        let Some(found) = found else { return true };
        if found.is_empty() {
            return false;
        }
        let answers: Vec<Option<bool>> = found.iter().flat_map(|sha| forms.iter().map(move |commit| (commit, sha))).map(|(commit, sha)| is_ancestor(objects, commit, sha)).collect();
        if answers.iter().any(|answer| *answer != Some(false)) {
            return true;
        }
        let present: Vec<Option<bool>> = forms.iter().map(|commit| *reached.borrow_mut().entry(commit.clone()).or_insert_with(|| branches_carrying(view, commit).map(|found| !found.is_empty()))).collect();
        present.contains(&None) || !present.contains(&Some(true))
    })
}

/// Put the files each delivery added to the operator, with those an earlier run recorded, and schedule the ones taken out.
pub fn settle_arrivals(at: &At<'_, '_, '_>, plan: &mut Plan<'_>, history: &History<'_>) -> SettledArrivals {
    let (environment, slug) = (at.run.environment, at.run.slug);
    let mut excluded: BTreeSet<SurrogateText> = plan.scan_findings.iter().flat_map(|finding| std::iter::once(&finding.path).chain(at.linked.files_behind(&finding.path))).cloned().collect();
    excluded.extend(plan.asked.iter().cloned());
    excluded.extend(plan.swept.iter().cloned());
    excluded.extend(history.cleaned_at_head.iter().cloned());
    excluded.extend(plan.removals.blobs.keys().cloned());
    excluded.extend(plan.purges.paths.iter().cloned());
    excluded.extend(plan.substitutes.by_path.keys().cloned());
    excluded.extend(plan.uncharacterized_paths.iter().flat_map(|(_, paths)| paths.iter().cloned()));
    let confirmed = &history.payloads.confirmed;
    let handled = |path: &SurrogateText, blob: &str| confirmed.contains(&(path.clone(), blob.to_string()));
    let (decided, decided_read) = read_decisions(environment, slug);
    let (mut seen, mut added_by): (BTreeSet<FileVersion>, AddedBy) = (BTreeSet::new(), BTreeMap::new());
    let mut live = ArrivalAnswers::default();
    let commits: Vec<String> = plan.deliveries.iter().map(|(sha, _)| sha.clone()).collect();
    crate::remediation::delivery::brought_by_each(at.objects, &commits, &mut plan.brought);
    let mut questions = questions_from_history(at.objects, &plan.deliveries, &plan.brought, &excluded, &handled, &mut live, &mut added_by, &mut seen);
    let (records, unreadable) = read_all(environment, slug);
    let mut unreadable: Vec<String> = unreadable.iter().map(|path| path.display().to_string()).collect();
    if !decided_read {
        unreadable.push(state_dir(environment, slug).join(DECIDED_NAME).display().to_string());
    }
    let held = held_since_delivery(at);
    let recorded: Vec<DeliveryQuestion> = records.iter().flat_map(|record| record.deliveries.iter().cloned()).collect();
    questions.extend(from_records(&recorded, &excluded, &mut seen, &mut added_by, &*held, &handled));
    let earlier = standing(&decided, &added_by);
    let keeps: BTreeSet<FileVersion> = earlier.iter().filter(|(_, decision)| decision.decision == KEEP_DECISION).map(|(version, _)| version.clone()).collect();
    let mut questions = without(questions, &earlier);
    let settled = match at.resolver {
        Some(resolver) => {
            let mut put = with_mentions(at.objects, &questions[..questions.len().min(ASKED_PER_RUN)]);
            put.extend_from_slice(&questions[put.len()..]);
            questions = put;
            settle(&questions, resolver, &added_by)
        }
        None => Settled { undecided: questions, ..Settled::default() },
    };
    let mut out = SettledArrivals { decided: decided_read.then(|| decided.clone()), ..SettledArrivals::default() };
    let answered = decisions(&settled);
    let not_saved = if !answered.is_empty() && !(decided_read && add_decisions(environment, slug, &answered)) { answered.len() } else { 0 };
    let mut kept = keeps.clone();
    kept.extend(settled.kept.iter().map(|file| (file.path.clone(), file.blob.clone())));
    for record in records {
        let remaining = still_to_ask(&record.deliveries, &kept, &*held);
        keep_only(&record, &remaining);
        out.recorded.push((record, remaining));
    }
    let mut chosen: Vec<(SurrogateText, String, Vec<String>)> = settled.take_out.iter().map(|file| (file.path.clone(), file.blob.clone(), settled.delivered_in.get(&(file.path.clone(), file.blob.clone())).cloned().unwrap_or_default())).collect();
    chosen.extend(earlier.iter().filter(|(_, decision)| decision.decision == TAKE_OUT_DECISION).map(|((path, blob), _)| (path.clone(), blob.clone(), added_by.get(&(path.clone(), blob.clone())).into_iter().flatten().cloned().collect())));
    let (mut too_large, mut gone) = (Vec::new(), Vec::new());
    for (path, blob, forms) in chosen {
        match register_blob_removal(at.plan_repo, &path, &blob, &mut out.taken, &forms) {
            Ok(Scheduled::TooLarge) => too_large.push(path.with_surrogates_replaced()),
            Ok(_) if out.taken.blobs.get(&path) == Some(&blob) => {
                out.forms.insert((path, blob), forms);
            }
            Ok(_) => {}
            Err(Stop::DeliveryGone(_)) => gone.push(path.with_surrogates_replaced()),
            Err(Stop::Unread(missed)) => {
                if !plan.unread.contains(&missed.0) {
                    plan.unread.push(missed.0);
                }
            }
        }
    }
    plan.removals.commits.extend(out.taken.commits.iter().cloned());
    out.to_record = settled.undecided.iter().filter(|question| !question.recorded).cloned().collect();
    let mut unread = plan.unread_deliveries.clone();
    unread.extend(live.unread.iter().cloned());
    plan.arrival_reasons.extend(arrival_reasons(&settled, &live.first_commits, &unread, &too_large, &unreadable, &gone, not_saved));
    out
}

/// Name what the operator decided and what is left to decide about the files added beside a payload.
fn arrival_reasons(settled: &Settled, first_commits: &[String], unread: &[String], too_large: &[String], records_unread: &[String], gone: &[String], not_saved: usize) -> Vec<Reason> {
    let fit = |names: &[String]| names_that_fit(names, DETAIL_ROOM);
    let mut reasons = Vec::new();
    if !gone.is_empty() {
        reasons.push(Reason::with(Cause::ArrivalsDeliveryGone, &fit(gone), ""));
    }
    if not_saved > 0 {
        reasons.push(Reason::with(Cause::ArrivalsAnswersNotSaved, &not_saved.to_string(), ""));
    }
    if !records_unread.is_empty() {
        reasons.push(Reason::with(Cause::ArrivalsRecordUnreadable, &fit(records_unread), ""));
    }
    let undecided: Vec<String> = settled.undecided.iter().flat_map(|question| question.files.iter().map(|file| file.path.with_surrogates_replaced())).collect();
    if !undecided.is_empty() {
        reasons.push(Reason::with(Cause::ArrivalsUndecided, &undecided.len().to_string(), &fit(&undecided)));
    }
    if !first_commits.is_empty() {
        reasons.push(Reason::with(Cause::ArrivalsInFirstCommit, &fit(first_commits), ""));
    }
    if !unread.is_empty() {
        reasons.push(Reason::with(Cause::ArrivalsUnread, &fit(unread), ""));
    }
    if !too_large.is_empty() {
        reasons.push(Reason::with(Cause::HistoryTooLargeToEnumerate, &fit(too_large), ""));
    }
    if !settled.kept.is_empty() {
        let kept: Vec<String> = settled.kept.iter().map(|file| file.path.with_surrogates_replaced()).collect();
        reasons.push(Reason::with(Cause::ArrivalsKept, &kept.len().to_string(), &fit(&kept)));
    }
    reasons
}
