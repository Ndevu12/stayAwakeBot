//! What the history the rewrite covers holds besides what the scan named: the confirmed versions in
//! it, the older ones and those other refs reach, and where each in-place repair applies.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use saw_git::history::reads::ObjectReads;
use saw_git::pushed::adding_commits;
use saw_git::write::rebuild::{commits_to_rebuild, ordered_graph};
use saw_model::fix_report::amend_outcome::{AmendOutcome, DETAIL_ROOM, Reason, names_that_fit};
use saw_model::fix_report::cause::Cause;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::arrivals::SettledArrivals;
use super::plan_state::{At, CleanStep, Plan, short};
use crate::amend::history::{HistoryPayloads, REWRITTEN_VERSIONS, Version, branches_carrying_any, confirmed_versions, note_decided, partly_read_reasons, past_versions, place_history_findings, read_other_refs, read_past_commits, rewrite_boundary};
use crate::amend::plan::{TextCheck, carrying_commits, holding_a_confirmed_version, only_the_confirmed, refs_still_reaching};
use crate::remediation::delivery::confirmed_for_removal;

/// What reading the history found, with where each repair applies and what is left to the operator.
pub struct History<'a> {
    pub payloads: HistoryPayloads<'a>,
    pub decided: BTreeSet<Version>,
    pub undecided: BTreeSet<SurrogateText>,
    pub older_found: Vec<String>,
    pub cleaned_at_head: BTreeSet<SurrogateText>,
    /// Each path repaired only within part of the rewrite: that part, and the check outside it.
    pub clean_in: BTreeMap<SurrogateText, (BTreeSet<String>, TextCheck<'a>)>,
    pub in_history: BTreeSet<SurrogateText>,
    /// The branches that reached the scan's payload before the history pass, when there was one.
    pub heads_now: Option<BTreeSet<String>>,
    pub refusal: Option<AmendOutcome>,
}

impl History<'_> {
    /// Tell whether another step decides about a version.
    pub fn left_to_another_step(&self, at: &At<'_, '_, '_>, plan: &Plan<'_>, path: &SurrogateText, oid: &str) -> bool {
        left_to_another_step(at, plan, &self.decided, &self.undecided, path, oid)
    }
}

fn left_to_another_step(at: &At<'_, '_, '_>, plan: &Plan<'_>, decided: &BTreeSet<Version>, undecided: &BTreeSet<SurrogateText>, path: &SurrogateText, oid: &str) -> bool {
    if decided.contains(&(path.clone(), oid.to_string())) || undecided.contains(path) || plan.removals.blobs.get(path).is_some_and(|held| held == oid) {
        return true;
    }
    if plan.substitutes.by_path.get(path).is_some_and(|(former, _)| former == oid) {
        return true;
    }
    if let Some(step) = plan.clean.get(path) {
        return (step.carries)(&at.objects.blob_text(oid).unwrap_or_default());
    }
    plan.swept.contains(path) || plan.purges.paths.contains(path)
}

/// Read the history the rewrite covers, and the older history when `read_older`.
pub fn read_history<'a>(at: &At<'_, 'a, '_>, plan: &mut Plan<'a>, read_older: bool) -> History<'a> {
    let (reading, placing) = (at.reading, at.run.placing);
    let mut payloads = HistoryPayloads::default();
    let (mut decided, mut undecided) = (BTreeSet::new(), BTreeSet::new());
    for finding in plan.scan_findings.iter().filter(|finding| confirmed_for_removal(finding) && !finding.advisory_only && !finding.path.with_surrogates_replaced().is_empty()) {
        for file in at.linked.files_or_itself(&finding.path) {
            note_decided(at.objects, "HEAD", file, &mut decided, &mut undecided, &mut plan.unread);
        }
    }
    let mut owned: BTreeSet<SurrogateText> = plan.clean.keys().cloned().collect();
    owned.extend(plan.substitutes.by_path.keys().cloned());
    owned.extend(plan.purges.paths.iter().cloned());
    owned.extend(plan.swept.iter().cloned());
    let mut planned = plan.every_planned_path();
    planned.extend(decided.iter().map(|(path, _)| path).chain(&undecided).cloned());
    let mut infected_now: BTreeSet<String> = plan.infected.iter().map(|(sha, _)| sha.clone()).collect();
    for commits in [&plan.clean_shas, &plan.removals.commits, &plan.substitutes.commits, &plan.purges.commits] {
        infected_now.extend(commits.iter().cloned());
    }
    infected_now.extend(plan.uncharacterized.keys().cloned());
    let mut older_found = Vec::new();
    let (mut repaired_in_the_rewrite, mut rewrite_region) = (None::<BTreeSet<SurrogateText>>, BTreeSet::new());
    let mut heads_now_names = None;
    {
        let skip = |path: &SurrogateText, oid: &str| left_to_another_step(at, plan, &decided, &undecided, path, oid);
        let listed: Vec<String> = infected_now.iter().cloned().collect();
        let heads_now = if listed.is_empty() { Some(Vec::new()) } else { branches_carrying_any(reading, &listed) };
        let tips: Vec<String> = heads_now.iter().flatten().map(|(_, tip, _)| tip.clone()).collect();
        if !tips.is_empty() {
            heads_now_names = heads_now.as_ref().map(|heads| heads.iter().map(|(name, _, _)| name.clone()).collect::<BTreeSet<String>>());
        }
        let graph_now = if tips.is_empty() { None } else { ordered_graph(at.run.git, at.run.repo, &tips) };
        if infected_now.is_empty() {
            read_past_commits(reading, placing, &skip, &owned, &planned, &mut payloads);
        } else if heads_now.is_none() || (!tips.is_empty() && graph_now.is_none()) {
            payloads.unread.push(REWRITTEN_VERSIONS.to_string());
        } else if let Some(graph_now) = graph_now {
            let boundary = rewrite_boundary(&commits_to_rebuild(&graph_now, &infected_now));
            let found = confirmed_versions(reading, &tips, &boundary, &skip, &mut payloads, REWRITTEN_VERSIONS, None);
            place_history_findings(reading, placing, &found, &skip, &owned, &mut payloads);
            if read_older {
                repaired_in_the_rewrite = Some(payloads.excise.keys().cloned().collect());
                rewrite_region = payloads.region.keys().cloned().collect();
                let older = past_versions(reading, &skip, &mut payloads);
                older_found.extend(older.iter().map(|(_, entry)| format!("{} in {}", entry.path.with_surrogates_replaced(), short(&entry.commit))));
                place_history_findings(reading, placing, &older, &skip, &owned, &mut payloads);
            }
            read_other_refs(reading, &skip, &planned, &mut payloads);
        }
    }
    let region: Vec<(String, Vec<String>)> = payloads.region.iter().map(|(sha, parents)| (sha.clone(), parents.clone())).collect();
    let wanted: BTreeSet<Version> = payloads.take_out.keys().cloned().collect();
    match adding_commits(at.run.git, at.run.repo, &region, &wanted) {
        None => payloads.unread.push(REWRITTEN_VERSIONS.to_string()),
        Some(adding) => {
            for (key, commits) in adding {
                payloads.take_out.entry(key).or_default().extend(commits);
            }
        }
    }
    let heads_now = heads_now_names;
    let mut history = History { payloads, decided, undecided, older_found, cleaned_at_head: plan.clean.keys().cloned().collect(), clean_in: BTreeMap::new(), in_history: BTreeSet::new(), heads_now, refusal: None };
    history.refusal = repairs_in_history(at, plan, &mut history, repaired_in_the_rewrite, &rewrite_region);
    plan.unhandled.extend(history.payloads.manual.iter().cloned());
    plan.unread.extend(history.payloads.unread.iter().cloned());
    history.in_history = history.payloads.take_out.keys().map(|(path, _)| path.clone()).collect();
    history.in_history.extend(history.payloads.excise.keys().cloned());
    history.in_history.extend(history.payloads.manual.iter().map(|name| SurrogateText::from(name.rsplit_once(" in ").map_or(name.as_str(), |(path, _)| path))));
    history
}

/// Schedule each in-place repair the history pass found along the commits within the rewrite that carry it.
fn repairs_in_history<'a>(at: &At<'_, 'a, '_>, plan: &mut Plan<'a>, history: &mut History<'a>, repaired_in_the_rewrite: Option<BTreeSet<SurrogateText>>, rewrite_region: &BTreeSet<String>) -> Option<AmendOutcome> {
    let confirmed = history.payloads.confirmed.clone();
    for (path, repair) in history.payloads.excise.clone() {
        let Some(step) = CleanStep::shared(&repair) else { continue };
        let limited = repaired_in_the_rewrite.is_some() && !history.cleaned_at_head.contains(&path);
        let in_rewrite = repaired_in_the_rewrite.as_ref().is_some_and(|repaired| repaired.contains(&path));
        let every_copy = format!("every copy of {}", path.with_surrogates_replaced());
        let mut carries = Rc::clone(&step.carries);
        if limited && !in_rewrite {
            let Some(narrowed) = only_the_confirmed(at.objects, &path, Rc::clone(&carries), &confirmed) else {
                plan.unread.push(every_copy);
                continue;
            };
            carries = narrowed;
        }
        let carrying = match carrying_commits(at.plan_repo, &path, &*carries) {
            Err(missed) => {
                plan.unread.push(missed.0);
                continue;
            }
            Ok(None) => return Some(plan.refuse(at.run.display, Cause::HistoryTooLargeToEnumerate, &path.with_surrogates_replaced())),
            Ok(Some(carrying)) => carrying,
        };
        let mut within: Vec<String> = carrying.into_iter().filter(|sha| history.payloads.region.contains_key(sha)).collect();
        if limited && in_rewrite {
            let exact = only_the_confirmed(at.objects, &path, Rc::clone(&carries), &confirmed);
            let confirmed_here: BTreeSet<String> = match holding_a_confirmed_version(at.objects, &path, &within, &confirmed) {
                Err(missed) => {
                    plan.unread.push(missed.0);
                    continue;
                }
                Ok(found) => found.into_iter().collect(),
            };
            let Some(exact) = exact else {
                plan.unread.push(every_copy);
                continue;
            };
            within.retain(|sha| rewrite_region.contains(sha) || confirmed_here.contains(sha));
            history.clean_in.insert(path.clone(), (rewrite_region.clone(), exact));
        }
        plan.clean.insert(path.clone(), CleanStep { carries, corrector: step.corrector });
        plan.clean_shas.extend(within.iter().cloned());
        plan.clean_holders.insert(path, within.into_iter().collect());
    }
    None
}

/// Refuse when nothing is left to rewrite, naming why.
pub fn nothing_to_rewrite(at: &At<'_, '_, '_>, plan: &Plan<'_>, history: &History<'_>, settled: &SettledArrivals) -> Option<AmendOutcome> {
    let display = at.run.display;
    let payloads = &history.payloads;
    if !(plan.infected.is_empty() && plan.clean.is_empty() && plan.removals.blobs.is_empty() && plan.substitutes.by_path.is_empty() && plan.purges.paths.is_empty() && settled.arrived_is_empty(plan) && payloads.take_out.is_empty()) {
        return None;
    }
    if !plan.unhandled.is_empty() {
        let mut names = plan.unhandled.clone();
        names.sort();
        return Some(plan.refusal(display, Reason::with(Cause::PayloadNeedsManualRecovery, &names.len().to_string(), &names.join(", ")), "", Vec::new()));
    }
    if !plan.unread.is_empty() {
        let names: Vec<String> = plan.unread.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect();
        return Some(plan.refuse(display, Cause::HistoryUnreadable, &names_that_fit(&names, DETAIL_ROOM)));
    }
    let found_at: BTreeSet<String> = payloads.confirmed.iter().chain(&history.decided).map(|(path, _)| path.with_surrogates_replaced()).collect();
    let partly = partly_read_reasons(&payloads.partly_read, &payloads.runnable, &found_at, payloads.submodules);
    let cut: Vec<Reason> = if payloads.cut_at > 0 { vec![Reason::with(Cause::PastCommitsReadInPart, &payloads.cut_at.to_string(), "")] } else { Vec::new() };
    if !payloads.on_other_refs.is_empty() {
        let (reaching, unsure) = refs_still_reaching(at.plan_repo, &payloads.on_other_refs, &[]);
        let names = if !reaching.is_empty() { reaching } else if !unsure.is_empty() { unsure } else { vec!["another ref".to_string()] };
        let named = cut.into_iter().chain(partly).collect();
        return Some(plan.refusal(display, Reason::with(Cause::PayloadReachableFromOtherRefs, &names_that_fit(&names, DETAIL_ROOM), ""), "", named));
    }
    if payloads.cut_at > 0 {
        return Some(plan.refusal(display, Reason::with(Cause::PastCommitsReadInPart, &payloads.cut_at.to_string(), ""), "", partly));
    }
    Some(plan.refusal(display, Reason::bare(if plan.infected_uncommitted { Cause::PayloadOnlyUncommitted } else { Cause::NoConfirmedPayload }), "", partly))
}
