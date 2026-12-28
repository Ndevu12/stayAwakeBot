//! What the scan of the repository plans: the merges swept, the files repaired in place along every
//! name they had, the foreign files taken out whole, the varied ones purged and the deliveries.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use saw_git::history::GitRepo;
use saw_git::history::deliveries::commit_named;
use saw_git::merge::Unread;
use saw_git::working_tree::left_out::marks;
use saw_git::write::amend::{is_dirty, uncommitted};
use saw_model::fix_report::amend_outcome::{AmendOutcome, Reason};
use saw_model::fix_report::cause::Cause;
use saw_platform::files::{path_of_text, same_file, with_every_folder_there};
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{Found, RewriteRun};
use super::copies::{held_nothing_else, split_by_confirmed, was_there_before};
use super::plan_state::{At, CleanStep, Plan, RepairFor, refused_alone};
use super::staged_ends::opens_a_file_only_staged;
use crate::amend::history::{ByEveryName, LinkedFiles, StoredEnd, add_file_findings, code_loader_repair, committed_scan, every_copy, naming_unread, repair_checks, stored_entry};
use crate::amend::plan::{Scheduled, add_version_carriers, carrying_commits, confirmed_deliveries, content_targets, foreign_history, foreign_targets, former_paths, predates_content_targets, register_purge};
use crate::fix::FolderScan;
use crate::remediation::oracle::{ContentJudge, could_not_judge};
use crate::remediation::delivery::{UNRESOLVED, add_first_carriers, brought_by_each, confirmed_for_removal, sweep_merges};

/// What a plan starts from.
#[derive(Default)]
pub struct Scanned {
    pub scan: FolderScan,
    /// The files found through links in the last commit.
    pub linked: LinkedFiles,
    /// The path and signature of each finding that takes a change since the last commit.
    pub only_in_folder: BTreeSet<(SurrogateText, String)>,
}

/// What shows that the finding of a name is about a stored file the name can lead to, the surest first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Evidence {
    Infected,
    /// The operator's allowlist accepts what is found in it.
    InfectedAndAccepted,
    OpenedOnTheDisk,
}

/// Give the scan to plan from, with what the last commit holds when the folder differs from it, or refuse.
#[allow(clippy::result_large_err)]
pub fn scan_to_plan(run: &RewriteRun<'_>, objects: &GitRepo<'_>, scan: &FolderScan, found: &mut Found) -> Result<Scanned, AmendOutcome> {
    let refused = |cause: Cause, detail: &str| refused_alone(run.display, Reason::with(cause, detail, ""));
    if !run.keep_operator_changes && is_dirty(run.git, run.scratch, run.repo) {
        return Err(refused(Cause::WorkingTreeNotClean, ""));
    }
    if scan.error_besides_unchecked_merges() {
        return Err(refused(Cause::ScanDidNotFinish, ""));
    }
    found.merges_left_unchecked = scan.merges_left_unchecked.clone();
    let found_in_folder: BTreeSet<SurrogateText> = scan.findings.iter().map(|finding| finding.path.clone()).collect();
    let (mut scan, mut only_in_folder) = (scan.clone(), BTreeSet::new());
    let differs = differing_from_head(run);
    if differs.as_ref().is_none_or(|files| !files.is_empty()) {
        match committed_scan(objects, run.repo, run.committed) {
            Some(committed) if !committed.error_besides_unchecked_merges() => {
                only_in_folder = file_findings(&scan).difference(&file_findings(&committed)).cloned().collect();
                add_file_findings(&mut scan, &committed);
            }
            _ => return Err(refused(Cause::ScanDidNotFinish, "")),
        }
    }
    let confirmed: BTreeSet<SurrogateText> = scan.findings.iter().filter(|finding| confirmed_for_removal(finding) && !finding.advisory_only).map(|finding| finding.path.clone()).collect();
    found.confirmed = !confirmed.is_empty();
    let head = commit_named(objects, "HEAD");
    if confirmed.is_empty() || head.is_empty() {
        return Ok(Scanned { scan, only_in_folder, ..Scanned::default() });
    }
    let evidence = |name: &SurrogateText, end: StoredEnd<'_>| {
        let (judge, shown, content) = (run.placing.judge, name.with_surrogates_replaced(), objects.blob_bytes(end.id));
        let is_confirmed = |said: Option<String>| said.is_some() && !could_not_judge(said.as_deref());
        if content.as_ref().is_some_and(|content| is_confirmed(judge.confirms_behind_a_link(content, &shown, end.file))) {
            return Some(Evidence::Infected);
        }
        if content.as_ref().is_some_and(|content| is_confirmed(judge.confirms(content, &shown, false))) {
            return Some(Evidence::InfectedAndAccepted);
        }
        let is_read_here = (end.is_the_only_one || found_in_folder.contains(name)) && opens_on_the_disk(run.repo, name, end.file);
        is_read_here.then_some(Evidence::OpenedOnTheDisk)
    };
    let linked = LinkedFiles::followed_in(objects, &head, confirmed.clone(), evidence).ok_or_else(|| refused(Cause::HistoryUnreadable, "the links of the last commit"))?;
    let judge = ByEveryName { judge: run.placing.judge, linked: &linked };
    only_in_folder.retain(|(path, _)| !linked.files_or_itself(path).into_iter().any(|file| is_a_committed_payload(run.repo, path, file, differs.as_ref(), &judge)));
    let left: Vec<PathBuf> = confirmed.iter().filter(|path| only_in_folder.iter().any(|(only, _)| only == *path)).filter_map(path_of_text).collect();
    if !left.is_empty() {
        let there = run.committed.scan_checkout(run.repo, &head, left).filter(|there| !there.error_besides_unchecked_merges());
        let there = file_findings(&there.ok_or_else(|| refused(Cause::ScanDidNotFinish, ""))?);
        only_in_folder.retain(|found| !there.contains(found));
    }
    Ok(Scanned { scan, linked, only_in_folder })
}

/// Give the path and signature of each finding about a file.
fn file_findings(scan: &FolderScan) -> BTreeSet<(SurrogateText, String)> {
    scan.findings.iter().filter(|finding| finding.commit_sha.as_deref().is_none_or(str::is_empty)).map(|finding| (finding.path.clone(), finding.signature_id.clone())).collect()
}

/// Plan the steps the scan calls for, or refuse.
pub fn plan_targets<'a>(at: &At<'_, 'a, '_>, mut scan: FolderScan, only_in_folder: &BTreeSet<(SurrogateText, String)>, plan: &mut Plan<'a>) -> Option<AmendOutcome> {
    let display = at.run.display;
    let found = scan.findings.len();
    scan.findings.retain(|finding| !only_in_folder.contains(&(finding.path.clone(), finding.signature_id.clone())) || !at.linked.files_or_itself(&finding.path).into_iter().all(|file| is_clean_in_the_last_commit(at, file)));
    plan.infected_uncommitted = scan.findings.len() < found;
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

/// List the files that may not be as HEAD holds them, the changed ones and those left out of the folder. None when git could not say.
fn differing_from_head(run: &RewriteRun<'_>) -> Option<BTreeSet<SurrogateText>> {
    let changed = uncommitted(run.git, run.scratch, run.repo)?;
    Some(marks(run.git, run.repo)?.left_out.iter().chain(&changed).map(|path| decoded(path)).collect())
}

/// Tell whether a name in the folder opens a file there, once every folder on its way is there.
fn opens_on_the_disk(repo: &Path, name: &SurrogateText, file: &SurrogateText) -> bool {
    let place = |path: &SurrogateText| path_of_text(path).map(|path| repo.join(path));
    name == file || place(name).zip(place(file)).is_some_and(|(name, file)| same_file(&with_every_folder_there(&name), &file))
}

/// Tell whether a name in the folder opens the file it leads to in the last commit, unchanged and a payload by itself.
fn is_a_committed_payload(repo: &Path, name: &SurrogateText, file: &SurrogateText, differs: Option<&BTreeSet<SurrogateText>>, judge: &dyn ContentJudge) -> bool {
    let is_unchanged = opens_on_the_disk(repo, name, file) && differs.is_some_and(|differs| !differs.contains(file));
    let content = path_of_text(file).filter(|_| is_unchanged).map(|file| repo.join(file)).and_then(|file| std::fs::read(file).ok());
    let verdict = content.and_then(|content| judge.confirms(&content, &file.with_surrogates_replaced(), false));
    verdict.is_some() && !could_not_judge(verdict.as_deref())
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
    for target in content_targets(at.objects, &scan.findings, at.linked, placing, &mut plan.unread) {
        let path = target.file.clone();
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
    for path in foreign_targets(&scan.findings, at.linked, at.run.placing.judge) {
        if plan.clean.contains_key(&path) || plan.swept.contains(&path) {
            continue;
        }
        let outcome = (|| -> Result<Option<AmendOutcome>, Unread> {
            let Some(entry) = stored_entry(at.objects, "HEAD", &path)? else { return Ok(None) };
            if opens_a_file_only_staged(at.objects, &path, &entry) {
                return Ok(None);
            }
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
            let (accepted, others): (Vec<_>, Vec<_>) = others.into_iter().partition(|copy| is_accepted_at(at, scan, &path, copy));
            if kept || !accepted.is_empty() {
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

/// Tell whether the operator's allowlist accepts at another path what the scan found in a file.
fn is_accepted_at(at: &At<'_, '_, '_>, scan: &FolderScan, file: &SurrogateText, copy: &SurrogateText) -> bool {
    let found_in_it = scan.findings.iter().filter(|finding| confirmed_for_removal(finding) && at.linked.files_or_itself(&finding.path).contains(&file));
    found_in_it.into_iter().any(|finding| at.run.placing.judge.is_accepted_at_its_file(finding, copy))
}

/// Tell whether the last commit holds a file with nothing in it that saw confirms.
fn is_clean_in_the_last_commit(at: &At<'_, '_, '_>, file: &SurrogateText) -> bool {
    matches!(stored_entry(at.objects, "HEAD", file), Ok(Some(_))) && (at.survives)("HEAD", file).is_none()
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
