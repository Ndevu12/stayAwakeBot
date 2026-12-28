//! Where a confirmed version in history is repaired: in place when a repair leaves it clean, or taken out whole.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use saw_detect::signatures::Signature;
use saw_git::history::reads::ObjectReads;
use saw_git::pushed::Introduced;
use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::beside_another::is_malware_in;
use super::linked_files::stored_files;
use super::{HistoryPayloads, Reading, Repair, Skip, Version, every_copy, naming_unread};
use crate::remediation::changes::{ChangeAction, GitignoreMarkers, TextRepair, repair_for};
use crate::remediation::delivery::merge_that_alone_brought;
use crate::remediation::footprint::{carries_code_loader, carries_footprint, code_loader_corrector, corrector_for, foreign_path};
use crate::remediation::oracle::ContentJudge;

/// What placing a finding reads: the flat signatures, the gitignore markers and the judge of one file's content.
pub struct Placing<'a> {
    pub signatures: &'a [Signature],
    pub gitignore_markers: &'a GitignoreMarkers,
    pub judge: &'a dyn ContentJudge,
}

/// The in-place repair for a finding: the footprint's own excision, or the text repair the working-tree fix makes.
pub fn repair_checks<'a>(finding: &Finding, placing: &Placing<'a>) -> Repair<'a> {
    let corrector = corrector_for(finding, placing.signatures).ok().flatten();
    let carries = carries_footprint(finding, placing.signatures).ok().flatten();
    if let (Some(corrector), Some(carries)) = (corrector, carries) {
        return Repair {
            carries: Some(Box::new(move |text: &str| carries(text).unwrap_or(true))),
            corrector: Some(Box::new(move |text: &str| corrector(text).ok().flatten())),
        };
    }
    let edit = repair_for(finding).and_then(|change| TextRepair::for_action(change.action, placing.gitignore_markers));
    let Some(edit) = edit.map(Rc::new) else { return Repair { carries: None, corrector: None } };
    let check = Rc::clone(&edit);
    Repair {
        carries: Some(Box::new(move |text: &str| check.repair(text).map_or(true, |repaired| repaired.is_some()))),
        corrector: Some(Box::new(move |text: &str| edit.repair(text).ok().flatten())),
    }
}

/// The code-loader seam's repair for a path, whatever the finding's category.
pub fn code_loader_repair<'a>(path: &str, signatures: &[Signature]) -> Repair<'a> {
    let carries = carries_code_loader(signatures).ok();
    let corrector = code_loader_corrector(path, signatures).ok();
    Repair {
        carries: carries.map(|carries| Box::new(move |text: &str| carries(text).unwrap_or(true)) as Box<dyn Fn(&str) -> bool>),
        corrector: corrector.map(|corrector| Box::new(move |text: &str| corrector(text).ok().flatten()) as Box<dyn Fn(&str) -> Option<String>>),
    }
}

/// Decide how each confirmed version in history is repaired at the stored file it was read from, given the paths another step already
/// rewrites. A version `skip` leaves to another step under the file's own path is left to it, one the last commit opens through a link
/// and no repair cleans is named.
pub fn place_history_findings<'a>(reading: &Reading<'_>, placing: &Placing<'a>, found: &[(Finding, Introduced)], skip: Skip<'_>, owned_paths: &BTreeSet<SurrogateText>, out: &mut HistoryPayloads<'a>) {
    let names = found.iter().map(|(_, entry)| &entry.path).collect();
    let commits: Vec<String> = out.region.keys().cloned().collect();
    let last_commit = ["HEAD".to_string()];
    let (Some(stored), Some(opened_now)) = (stored_files(reading.objects, commits.iter(), &names), stored_files(reading.objects, last_commit.iter(), &names)) else {
        out.unread.extend(found.iter().map(|(_, entry)| every_copy(&entry.path)));
        return;
    };
    let mut left: Vec<(SurrogateText, &Introduced, String)> = Vec::new();
    for (finding, entry) in found {
        let own_path = BTreeMap::from([(entry.path.clone(), BTreeSet::from([&entry.commit]))]);
        for (file, commits) in stored.get(&(entry.path.clone(), entry.oid.clone())).unwrap_or(&own_path) {
            let commit = commits.get(&entry.commit).or(commits.first()).map_or(&entry.commit, |commit| *commit);
            out.linked.add(file, &entry.path);
            out.confirmed.insert((file.clone(), entry.oid.clone()));
            if skip(file, &entry.oid) {
                continue;
            }
            let is_accepted = file != &entry.path && placing.judge.is_accepted_at_its_file(finding, file);
            let opened_by_the_last_commit = file != &entry.path && opened_now.get(&(entry.path.clone(), entry.oid.clone())).is_some_and(|files| files.contains_key(file));
            let version = Introduced { commit: commit.clone(), ..entry.clone() };
            if is_accepted || !place_history_finding(reading, placing, finding, &version, file, owned_paths, opened_by_the_last_commit, out) {
                left.push((file.clone(), entry, commit.clone()));
            }
        }
    }
    for (file, entry, commit) in left {
        if !out.take_out.contains_key(&(file.clone(), entry.oid.clone())) {
            leave_to_the_operator(&file, entry, &commit, out);
        }
    }
}

/// Decide how one confirmed version is repaired: judged by the name it was read under, repaired at the stored file. Tells whether it is.
/// A version no repair cleans is taken out whole, one the path's repair alone leaves is named.
#[allow(clippy::too_many_arguments)]
fn place_history_finding<'a>(reading: &Reading<'_>, placing: &Placing<'a>, finding: &Finding, entry: &Introduced, file: &SurrogateText, owned_paths: &BTreeSet<SurrogateText>, opened_by_the_last_commit: bool, out: &mut HistoryPayloads<'a>) -> bool {
    let key = (file.clone(), entry.oid.clone());
    let removes_whole = repair_for(finding).is_some_and(|change| change.action == ChangeAction::Remove);
    if foreign_path(finding).is_some() || removes_whole {
        take_out(key, &entry.commit, out);
        return true;
    }
    let objects = reading.objects;
    let merge = naming_unread(&mut out.unread, || merge_that_alone_brought(objects, file, &entry.oid)).flatten();
    let listed = || out.judged.iter().map(|(path, _)| path).chain(owned_paths).cloned().collect();
    if let Some(merge) = merge.filter(|merge| is_malware_in(reading, merge, entry, &listed(), &mut out.unread)) {
        take_out(key, &merge, out);
        return true;
    }
    let text = objects.blob_text(&entry.oid);
    let (path, name) = (file.with_surrogates_replaced(), entry.path.with_surrogates_replaced());
    let confirms = |cleaned: &str| [&path, &name].into_iter().any(|name| placing.judge.confirms(cleaned.as_bytes(), name, false).is_some());
    let cleans = |fix: &Repair<'a>| {
        let (Some(carries), Some(corrector), Some(text)) = (&fix.carries, &fix.corrector, &text) else { return false };
        carries(text) && corrector(text).is_some_and(|cleaned| !carries(&cleaned) && !confirms(&cleaned))
    };
    if owned_paths.contains(file) {
        return false;
    }
    let candidates = || [Rc::new(repair_checks(finding, placing)), Rc::new(code_loader_repair(&path, placing.signatures))];
    let known = out.excise.get(file).cloned();
    let fixes: Vec<Rc<Repair<'a>>> = match &known {
        Some(known) => vec![Rc::clone(known)],
        None => candidates().into(),
    };
    if let Some(fix) = fixes.into_iter().find(|fix| cleans(fix)) {
        out.excise.insert(file.clone(), fix);
        out.repaired.insert(key);
        return true;
    }
    let another_repair_cleans = known.is_some() && candidates().iter().any(|fix| cleans(fix));
    if another_repair_cleans || opened_by_the_last_commit {
        return false;
    }
    take_out(key, &entry.commit, out);
    true
}

/// Name a version for the operator to recover by hand.
fn leave_to_the_operator(file: &SurrogateText, entry: &Introduced, commit: &str, out: &mut HistoryPayloads<'_>) {
    out.name_for_recovery(file, commit);
    out.named.extend([(file.clone(), entry.oid.clone()), (entry.path.clone(), entry.oid.clone())]);
}

fn take_out(key: Version, commit: &str, out: &mut HistoryPayloads<'_>) {
    out.take_out.entry(key.clone()).or_default().insert(commit.to_string());
    out.repaired.insert(key);
}
