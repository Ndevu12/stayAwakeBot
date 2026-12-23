//! What the scan of the repository plans: the merges swept, the files repaired in place along every
//! name they had, the foreign files taken out whole, the varied ones purged and the deliveries.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use saw_git::merge::Unread;
use saw_git::working_tree::left_out::marked_as_left_out;
use saw_git::write::amend::is_dirty;
use saw_model::fix_report::amend_outcome::AmendOutcome;
use saw_model::fix_report::cause::Cause;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::Found;
use super::copies::{held_nothing_else, split_by_confirmed, was_there_before};
use super::plan_state::{At, CleanStep, Plan, RepairFor};
use crate::amend::history::{add_file_findings, code_loader_repair, committed_scan, every_copy, naming_unread, repair_checks, stored_entry};
use crate::amend::plan::{Scheduled, add_version_carriers, carrying_commits, confirmed_deliveries, content_targets, foreign_history, foreign_targets, former_paths, predates_content_targets, register_purge};
use crate::fix::FolderScan;
use crate::remediation::delivery::{UNRESOLVED, add_first_carriers, brought_by_each, confirmed_for_removal, sweep_merges};

/// Plan the steps the scan calls for, or refuse.
pub fn plan_targets<'a>(at: &At<'_, 'a, '_>, scan: &FolderScan, plan: &mut Plan<'a>, found: &mut Found) -> Option<AmendOutcome> {
    let (run, display) = (at.run, at.run.display);
    if !run.keep_operator_changes && is_dirty(run.git, run.scratch, run.repo) {
        return Some(plan.refuse(display, Cause::WorkingTreeNotClean, ""));
    }
    if scan.error_besides_unchecked_merges() {
        return Some(plan.refuse(display, Cause::ScanDidNotFinish, ""));
    }
    found.merges_left_unchecked = scan.merges_left_unchecked.clone();
    let mut scan = scan.clone();
    if folder_differs_from_head(at) {
        match committed_scan(at.objects, run.repo, run.committed) {
            Some(committed) if !committed.error_besides_unchecked_merges() => add_file_findings(&mut scan, &committed),
            _ => return Some(plan.refuse(display, Cause::ScanDidNotFinish, "")),
        }
    }
    found.confirmed = scan.findings.iter().any(|finding| confirmed_for_removal(finding) && !finding.advisory_only);
    let sweeps = sweep_merges(at.objects, &scan.findings);
    if let Some((kind, detail)) = sweeps.failed.first() {
        let cause = if *kind == UNRESOLVED { Cause::ConfirmedCommitUnresolved } else { Cause::HistoryUnreadable };
        return Some(plan.refuse(display, cause, detail));
    }
    plan.infected = sweeps.swept.clone();
    plan.sweep_payload = sweeps.payload.clone();
    plan.uncharacterized = sweeps.left_to_ask.iter().map(|(sha, _)| (sha.clone(), ("shape".to_string(), short(sha)))).collect();
    plan.uncharacterized_paths = sweeps.left_to_ask.clone();
    plan.swept = plan.infected.iter().flat_map(|(_, paths)| paths.iter().cloned()).collect();
    let refusal = repaired_in_place(at, &scan, plan).or_else(|| taken_out_whole(at, &scan, plan)).or_else(|| followed_names(at, plan));
    if refusal.is_some() {
        return refusal;
    }
    for path in plan.varied.clone() {
        let held = naming_unread(&mut plan.unread, || register_purge(at.plan_repo, &path, &mut plan.purges, at.survives, Some(&mut plan.purge_holders)));
        if held == Some(Scheduled::TooLarge) {
            return Some(plan.refuse(display, Cause::HistoryTooLargeToEnumerate, &path.with_surrogates_replaced()));
        }
    }
    plan.deliveries = plan.infected.clone();
    let mut carriers = listed(&plan.clean_holders);
    carriers.extend(listed(&plan.removals.holders));
    carriers.extend(listed(&plan.purge_holders));
    add_first_carriers(at.objects, &carriers, &mut plan.deliveries, &mut plan.unread_deliveries);
    plan.proven = confirmed_deliveries(at.objects, &plan.infected, at.survives, &mut plan.unread_deliveries);
    add_version_carriers(at.plan_repo, &plan.proven, &mut plan.deliveries, &mut plan.unread_deliveries);
    let commits: Vec<String> = plan.deliveries.iter().map(|(sha, _)| sha.clone()).collect();
    brought_by_each(at.objects, &commits, &mut plan.brought);
    plan.scan_findings = scan.findings;
    None
}

/// Tell whether the folder may hold something else than HEAD records: changes, or files left out of it.
fn folder_differs_from_head(at: &At<'_, '_, '_>) -> bool {
    let run = at.run;
    marked_as_left_out(run.git, run.repo).is_none_or(|marked| !marked.is_empty()) || is_dirty(run.git, run.scratch, run.repo)
}

/// List each path's holders.
fn listed(holders: &BTreeMap<SurrogateText, BTreeSet<String>>) -> BTreeMap<SurrogateText, Vec<String>> {
    holders.iter().map(|(path, commits)| (path.clone(), commits.iter().cloned().collect())).collect()
}

/// The first twelve characters of a commit id.
fn short(sha: &str) -> String {
    super::plan_state::short(sha)
}

/// Schedule one repair along the commits that carry it: None when scheduled or skipped, else the refusal's cause.
fn schedule_repair<'a>(at: &At<'_, 'a, '_>, plan: &mut Plan<'a>, path: &SurrogateText, step: CleanStep<'a>, none_carrying: Option<Cause>) -> Result<bool, Cause> {
    let carries = Rc::clone(&step.carries);
    let carrying = match naming_unread(&mut plan.unread, || carrying_commits(at.plan_repo, path, &*carries)) {
        None => return Ok(false),
        Some(None) => return Err(Cause::HistoryTooLargeToEnumerate),
        Some(Some(carrying)) => carrying,
    };
    if carrying.is_empty() {
        return none_carrying.map_or(Ok(false), Err);
    }
    plan.clean.insert(path.clone(), step);
    plan.clean_shas.extend(carrying.iter().cloned());
    plan.clean_holders.insert(path.clone(), carrying.into_iter().collect());
    Ok(true)
}

/// Repair in place the confirmed files the scan names and those whose payload predates them.
fn repaired_in_place<'a>(at: &At<'_, 'a, '_>, scan: &FolderScan, plan: &mut Plan<'a>) -> Option<AmendOutcome> {
    let (display, placing) = (at.run.display, at.run.placing);
    for target in content_targets(at.objects, &scan.findings, placing, &mut plan.unread) {
        let path = target.finding.path.clone();
        let Some(step) = CleanStep::of(target.repair) else { continue };
        match schedule_repair(at, plan, &path, step, Some(Cause::ConfirmedCommitUnresolved)) {
            Err(cause) => return Some(plan.refuse(display, cause, &path.with_surrogates_replaced())),
            Ok(false) => continue,
            Ok(true) => {}
        }
        plan.cleaned_head.insert(path.clone(), target.cleaned);
        let finding = target.finding.clone();
        let under: RepairFor<'a> = Rc::new(move |name: &SurrogateText| repair_checks(&saw_model::finding::Finding { path: name.clone(), ..finding.clone() }, placing));
        plan.repair_under.insert(path, under);
    }
    let already: BTreeSet<SurrogateText> = plan.clean.keys().cloned().collect();
    for (path, repair) in predates_content_targets(at.objects, &scan.findings, placing, &already, &mut plan.unread) {
        let Some(step) = CleanStep::of(repair) else { continue };
        match schedule_repair(at, plan, &path, step, None) {
            Err(cause) => return Some(plan.refuse(display, cause, &path.with_surrogates_replaced())),
            Ok(false) => continue,
            Ok(true) => {}
        }
        let under: RepairFor<'a> = Rc::new(move |name: &SurrogateText| code_loader_repair(&name.with_surrogates_replaced(), placing.signatures));
        plan.repair_under.insert(path, under);
    }
    None
}

/// What one foreign path came to.
enum Foreign {
    Taken,
    Varied,
    Skipped,
    Refused(Cause, String),
}

/// Take out whole each foreign file every holder of which carries it, and every other path its blob was at.
fn taken_out_whole(at: &At<'_, '_, '_>, scan: &FolderScan, plan: &mut Plan<'_>) -> Option<AmendOutcome> {
    let display = at.run.display;
    for path in foreign_targets(&scan.findings) {
        if plan.clean.contains_key(&path) || plan.swept.contains(&path) {
            continue;
        }
        let outcome = (|| -> Result<Option<AmendOutcome>, Unread> {
            let Some(entry) = stored_entry(at.objects, "HEAD", &path)? else { return Ok(None) };
            match take_foreign(at, plan, &path, &entry.oid, true)? {
                Foreign::Refused(cause, detail) => return Ok(Some(plan.refuse(display, cause, &detail))),
                Foreign::Taken => {}
                Foreign::Varied | Foreign::Skipped => return Ok(None),
            }
            let elsewhere = match at.objects.blob_paths(&entry.oid) {
                Err(_) => return Ok(Some(plan.refuse(display, Cause::HistoryUnreadable, &every_copy(&path)))),
                Ok(None) => return Ok(Some(plan.refuse(display, Cause::HistoryTooLargeToEnumerate, &path.with_surrogates_replaced()))),
                Ok(Some(elsewhere)) => elsewhere,
            };
            let Some(content) = at.objects.blob_bytes(&entry.oid) else { return Err(Unread(every_copy(&path))) };
            let (malware, others) = split_by_confirmed(at, &content, &path, elsewhere);
            let kept = was_there_before(at, &entry.oid, &malware, &others)?;
            if kept {
                plan.shared_contents.entry(entry.oid.clone()).or_default().extend(malware.iter().cloned());
            }
            for former in malware.into_iter().chain(others.into_iter().filter(|_| !kept)) {
                if plan.removals.blobs.contains_key(&former) || plan.varied.contains(&former) || plan.clean.contains_key(&former) {
                    continue;
                }
                if plan.swept.contains(&former) && !(kept && held_nothing_else(at, &former, &entry.oid)?) {
                    continue;
                }
                if let Foreign::Refused(cause, detail) = take_foreign(at, plan, &former, &entry.oid, false)? {
                    return Ok(Some(plan.refuse(display, cause, &detail)));
                }
            }
            Ok(None)
        })();
        let mut unread = std::mem::take(&mut plan.unread);
        let refusal = naming_unread(&mut unread, || outcome).flatten();
        plan.unread = unread;
        if refusal.is_some() {
            return refusal;
        }
    }
    None
}

/// Schedule one path's foreign blob for removal, skipping a first path whose blob nothing foreign holds and refusing a later one.
fn take_foreign(at: &At<'_, '_, '_>, plan: &mut Plan<'_>, path: &SurrogateText, oid: &str, first: bool) -> Result<Foreign, Unread> {
    let shown = path.with_surrogates_replaced();
    let Some((holders, foreign)) = foreign_history(at.plan_repo, path, oid)? else { return Ok(Foreign::Refused(Cause::HistoryTooLargeToEnumerate, shown)) };
    if foreign.is_empty() {
        return Ok(if first { Foreign::Skipped } else { Foreign::Refused(Cause::PayloadStillReachable, shown) });
    }
    if holders.iter().collect::<BTreeSet<_>>() != foreign.iter().collect::<BTreeSet<_>>() {
        plan.varied.push(path.clone());
        return Ok(Foreign::Varied);
    }
    plan.removals.blobs.insert(path.clone(), oid.to_string());
    plan.removals.commits.extend(foreign.iter().cloned());
    plan.removals.holders.insert(path.clone(), foreign.into_iter().collect());
    Ok(Foreign::Taken)
}

/// Follow each repaired file back through the names it had, repairing every former name that carries the payload.
fn followed_names<'a>(at: &At<'_, 'a, '_>, plan: &mut Plan<'a>) -> Option<AmendOutcome> {
    let display = at.run.display;
    let mut following: Vec<SurrogateText> = plan.clean.keys().cloned().collect();
    while let Some(path) = following.pop() {
        let holders: Vec<String> = plan.clean_holders.get(&path).into_iter().flatten().cloned().collect();
        let formers = match naming_unread(&mut plan.unread, || former_paths(at.objects, &path, &holders)) {
            None => continue,
            Some(None) => return Some(plan.refuse(display, Cause::HistoryTooLargeToEnumerate, &path.with_surrogates_replaced())),
            Some(Some(formers)) => formers,
        };
        for (former, oid) in formers {
            if plan.clean.contains_key(&former) || plan.removals.blobs.contains_key(&former) || plan.varied.contains(&former) || plan.swept.contains(&former) {
                continue;
            }
            let Some(content) = at.objects.blob_bytes(&oid) else {
                naming_unread::<()>(&mut plan.unread, || Err(Unread(every_copy(&former))));
                break;
            };
            if at.run.placing.judge.confirms(&content, &former.with_surrogates_replaced(), false).is_none() {
                continue;
            }
            let Some(under) = plan.repair_under.get(&path).cloned() else { continue };
            let Some(step) = CleanStep::of(under(&former)) else { continue };
            match schedule_repair(at, plan, &former, step, None) {
                Err(cause) => return Some(plan.refuse(display, cause, &former.with_surrogates_replaced())),
                Ok(false) => continue,
                Ok(true) => {}
            }
            plan.repair_under.insert(former.clone(), under);
            following.push(former);
        }
    }
    None
}
