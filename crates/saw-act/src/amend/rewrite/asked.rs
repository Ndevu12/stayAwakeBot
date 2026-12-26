//! The files put to the operator before the rewrite: the uncertain ones, the confirmed ones no step
//! handles, those of a merge saw could not characterise and those of a merge it could not replace.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::reads::Entry;
use saw_git::write::replacement::replacement_tree;
use saw_model::fix_report::amend_outcome::AmendOutcome;
use saw_model::fix_report::cause::Cause;
use saw_model::fix_report::questions::{Answer, Question, REMOVE, RESTORE, Resolution, SUPPLY, UncertainItem};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::plan_state::{At, Plan, short};
use crate::amend::history::{committed_anywhere, naming_unread, stored_entry};
use crate::amend::plan::{Scheduled, Stop, path_items, register_merge_file_removal, register_operator_removal, register_substitute, register_supply, uncertain_items, unhandled_confirmed, unhandled_items};
use crate::remediation::delivery::{add_first_carriers, merge_that_alone_brought, origin_of};

/// Put each file the plan leaves to the operator, scheduling what the answers take out, or refuse.
pub fn put_to_the_operator(at: &At<'_, '_, '_>, plan: &mut Plan<'_>) -> Option<AmendOutcome> {
    let display = at.run.display;
    let too_large = |plan: &Plan<'_>, item: &UncertainItem| Some(plan.refuse(display, Cause::HistoryTooLargeToEnumerate, &item.path));
    if at.resolver.is_some() {
        let mut held: BTreeSet<SurrogateText> = plan.clean.keys().cloned().collect();
        held.extend(plan.removals.blobs.keys().cloned());
        held.extend(plan.swept.iter().cloned());
        held.extend(held.clone().iter().flat_map(|file| at.linked.names_of(file)).cloned());
        let (deliveries, brought) = (plan.deliveries.clone(), plan.brought.clone());
        let origin = |path: &SurrogateText| origin_of(path, &deliveries, &brought);
        for item in uncertain_items(at.objects, &plan.scan_findings.clone(), &held, &origin, &mut plan.unread) {
            if answered(at, plan, &item).is_some_and(|answer| answer.action == REMOVE) && operator_removal(at, plan, &SurrogateText::from(item.path.as_str()), "HEAD") == Some(Scheduled::TooLarge) {
                return too_large(plan, &item);
            }
        }
    }
    leave_to_the_other_steps(at, plan);
    let taken: BTreeSet<SurrogateText> = plan.infected.iter().flat_map(|(_, paths)| paths.iter().cloned()).collect();
    let mut unhandled = still_unhandled(at, plan, &taken, false);
    if at.resolver.is_some() && !unhandled.is_empty() {
        for item in unhandled_items(at.plan_repo, &plan.scan_findings.clone(), at.linked, &unhandled.iter().cloned().collect(), Some(at.survives), &mut plan.unread) {
            let path = SurrogateText::from(item.path.as_str());
            if let Some(answer) = answered(at, plan, &item)
                && answer_unhandled(at, plan, &path, answer) == Some(Scheduled::TooLarge)
            {
                return too_large(plan, &item);
            }
            let mut holders: BTreeSet<String> = BTreeSet::new();
            for from in [&plan.removals.holders, &plan.purge_holders, &plan.substitute_holders] {
                holders.extend(from.get(&path).into_iter().flatten().cloned());
            }
            plan.answered_holders.insert(path, holders);
        }
        unhandled = still_unhandled(at, plan, &taken, true);
    }
    plan.unhandled = unhandled.iter().map(SurrogateText::with_surrogates_replaced).collect();
    if let Some(refusal) = uncharacterized_merges(at, plan) {
        return Some(refusal);
    }
    if let Some(refusal) = blocked_merges(at, plan) {
        return Some(refusal);
    }
    let answered: BTreeMap<SurrogateText, Vec<String>> = plan.answered_holders.iter().filter(|(_, holders)| !holders.is_empty()).map(|(path, holders)| (path.clone(), holders.iter().cloned().collect())).collect();
    add_first_carriers(at.objects, &answered, &mut plan.deliveries, &mut plan.unread_deliveries);
    let dropped: BTreeSet<String> = plan.uncharacterized.keys().cloned().chain(plan.blocked_infected.keys().filter(|sha| !plan.handled_blocked.contains(*sha)).cloned()).collect();
    plan.deliveries.retain(|(sha, _)| !dropped.contains(sha));
    None
}

/// Drop from each swept merge the paths taken out elsewhere and those repaired in place, except a file that merge alone brought, which goes whole.
fn leave_to_the_other_steps(at: &At<'_, '_, '_>, plan: &mut Plan<'_>) {
    let mut infected = Vec::new();
    for (sha, paths) in std::mem::take(&mut plan.infected) {
        let mut kept = Vec::new();
        for path in paths {
            if plan.clean.contains_key(&path) && brought_alone(at, plan, &sha, &path) {
                plan.goes_whole(&path);
            }
            if !plan.clean.contains_key(&path) && !plan.removals.blobs.contains_key(&path) {
                kept.push(path);
            }
        }
        if !kept.is_empty() {
            infected.push((sha, kept));
        }
    }
    plan.infected = infected;
}

/// Tell whether a merge alone brought the file it holds at a path, naming what git could not read.
fn brought_alone(at: &At<'_, '_, '_>, plan: &mut Plan<'_>, merge: &str, path: &SurrogateText) -> bool {
    let by = naming_unread(&mut plan.unread, || match stored_entry(at.objects, merge, path)? {
        Some(entry) => merge_that_alone_brought(at.objects, path, &entry.oid),
        None => Ok(None),
    });
    by.flatten().is_some_and(|by| by == merge)
}

/// The confirmed paths no step handles yet, only those committed somewhere when the operator's changes are carried.
fn still_unhandled(at: &At<'_, '_, '_>, plan: &Plan<'_>, taken: &BTreeSet<SurrogateText>, with_substitutes: bool) -> Vec<SurrogateText> {
    let mut handled: BTreeSet<SurrogateText> = plan.removals.blobs.keys().cloned().collect();
    handled.extend(plan.purges.paths.iter().cloned());
    if with_substitutes {
        handled.extend(plan.substitutes.by_path.keys().cloned());
    }
    let found = unhandled_confirmed(&plan.scan_findings, at.linked, at.run.placing, taken, &plan.cleaned_head, &handled);
    found.into_iter().filter(|path| !at.run.keep_operator_changes || committed_anywhere(at.objects, path)).collect()
}

/// Put one file to the operator, noting it asked, and give the answer about it.
fn answered(at: &At<'_, '_, '_>, plan: &mut Plan<'_>, item: &UncertainItem) -> Option<Resolution> {
    plan.asked.insert(SurrogateText::from(item.path.as_str()));
    match at.resolver?.borrow_mut().resolve(&Question::Finding(item.clone())) {
        Answer::Finding(resolution) => Some(resolution),
        _ => None,
    }
}

/// Schedule what one removal step came to, naming in `unread` what git could not read.
fn noted(plan: &mut Plan<'_>, scheduled: Result<Scheduled, Stop>) -> Option<Scheduled> {
    match scheduled {
        Ok(done) => Some(done),
        Err(Stop::Unread(missed)) => naming_unread(&mut plan.unread, || Err(missed)),
        Err(Stop::DeliveryGone(path)) => naming_unread(&mut plan.unread, || Err(saw_git::merge::Unread(path.with_surrogates_replaced()))),
    }
}

/// Take a file out where the operator chose to, from `treeish` on.
fn operator_removal(at: &At<'_, '_, '_>, plan: &mut Plan<'_>, path: &SurrogateText, treeish: &str) -> Option<Scheduled> {
    let done = register_operator_removal(at.plan_repo, path, &mut plan.removals, &mut plan.purges, at.survives, treeish, Some(&mut plan.purge_holders));
    noted(plan, done)
}

/// Act on the operator's answer about a confirmed file no step handles.
fn answer_unhandled(at: &At<'_, '_, '_>, plan: &mut Plan<'_>, path: &SurrogateText, answer: Resolution) -> Option<Scheduled> {
    if answer.action == RESTORE {
        let (mode, oid) = answer.restore?;
        let done = register_substitute(at.plan_repo, path, Entry { mode, oid }, &mut plan.substitutes, "HEAD", Some(&mut plan.substitute_holders));
        return noted(plan, done.map_err(Stop::from));
    }
    if answer.action == SUPPLY {
        let content = answer.supply?;
        let done = register_supply(at.plan_repo, path, &content, &mut plan.substitutes, at.run.placing.judge, Some(&mut plan.substitute_holders));
        let done = noted(plan, done.map_err(Stop::from))?;
        match done {
            Scheduled::Carries => {
                plan.rejected_supply.insert(path.clone(), Cause::SuppliedContentRejected);
            }
            Scheduled::Unwritable => {
                plan.rejected_supply.insert(path.clone(), Cause::SuppliedContentUnwritable);
            }
            Scheduled::Done if plan.substitutes.by_path.contains_key(path) => {
                plan.supply_paths.insert(path.clone());
            }
            _ => {}
        }
        return Some(done);
    }
    if answer.action == REMOVE {
        return operator_removal(at, plan, path, "HEAD");
    }
    None
}

/// The paths of a commit's list that the commit still records.
fn present_in(at: &At<'_, '_, '_>, plan: &mut Plan<'_>, sha: &str, paths: &[SurrogateText]) -> Option<Vec<SurrogateText>> {
    let mut present = Vec::new();
    for path in paths {
        if naming_unread(&mut plan.unread, || stored_entry(at.objects, sha, path))?.is_some() {
            present.push(path.clone());
        }
    }
    Some(present)
}

/// Ask about the files of each merge saw could not characterise, dropping a merge whose files are all taken out.
fn uncharacterized_merges(at: &At<'_, '_, '_>, plan: &mut Plan<'_>) -> Option<AmendOutcome> {
    at.resolver?;
    for sha in plan.uncharacterized.keys().cloned().collect::<Vec<_>>() {
        let listed: Vec<SurrogateText> = plan.uncharacterized_paths.iter().find(|(commit, _)| *commit == sha).map(|(_, paths)| paths.clone()).unwrap_or_default();
        let Some(present) = present_in(at, plan, &sha, &listed).filter(|present| !present.is_empty()) else { continue };
        for item in path_items(at.objects, &present, &sha, &short(&sha), &mut plan.unread, &sha) {
            if answered(at, plan, &item).is_some_and(|answer| answer.action == REMOVE) && operator_removal(at, plan, &SurrogateText::from(item.path.as_str()), &sha) == Some(Scheduled::TooLarge) {
                return Some(plan.refuse(at.run.display, Cause::HistoryTooLargeToEnumerate, &item.path));
            }
        }
        if present.iter().all(|path| plan.removals.blobs.contains_key(path)) {
            plan.uncharacterized.remove(&sha);
        }
    }
    None
}

/// Ask about the files of each swept merge whose replacement could not be written, taking out those the operator chose.
fn blocked_merges(at: &At<'_, '_, '_>, plan: &mut Plan<'_>) -> Option<AmendOutcome> {
    let run = at.run;
    let still_carries = |treeish: &str, path: &SurrogateText| (at.survives)(treeish, path).is_some();
    for (sha, paths) in &plan.infected {
        if let Err(refused) = replacement_tree(run.git, run.scratch, run.repo, sha, paths, Some(&still_carries)) {
            let detail = if refused.reason.is_empty() { short(sha) } else { refused.reason };
            plan.blocked_infected.insert(sha.clone(), (refused.kind.to_string(), detail));
        }
    }
    if at.resolver.is_some() {
        for sha in plan.blocked_infected.keys().cloned().collect::<Vec<_>>() {
            let listed: Vec<SurrogateText> = plan.infected.iter().find(|(commit, _)| *commit == sha).map(|(_, paths)| paths.clone()).unwrap_or_default();
            let Some(present) = present_in(at, plan, &sha, &listed) else { continue };
            for item in path_items(at.objects, &present, &sha, &short(&sha), &mut plan.unread, &sha) {
                if !answered(at, plan, &item).is_some_and(|answer| answer.action == REMOVE) {
                    continue;
                }
                let path = SurrogateText::from(item.path.as_str());
                let done = register_merge_file_removal(at.plan_repo, &sha, &path, at.survives, &mut plan.purges, &mut plan.merge_taken);
                let (scheduled, own) = match done {
                    Ok((scheduled, own)) => (Some(scheduled), own),
                    Err(stop) => (noted(plan, Err(stop)), false),
                };
                if scheduled == Some(Scheduled::TooLarge) {
                    return Some(plan.refuse(run.display, Cause::HistoryTooLargeToEnumerate, &item.path));
                }
                if own {
                    plan.taken_from.entry(sha.clone()).or_default().insert(path);
                }
            }
        }
    }
    plan.removals.commits.extend(plan.merge_taken.commits.iter().cloned());
    let infected = plan.infected.clone();
    plan.handled_blocked = plan.blocked_infected.keys().filter(|sha| infected.iter().find(|(commit, _)| commit == *sha).is_some_and(|(_, paths)| paths.iter().all(|path| plan.taken_from.get(*sha).is_some_and(|taken| taken.contains(path))))).cloned().collect();
    None
}
