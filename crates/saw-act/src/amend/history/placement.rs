//! Where a confirmed version in history is repaired: in place when a repair leaves it clean, or taken out whole.

use std::collections::BTreeSet;
use std::rc::Rc;

use saw_detect::signatures::Signature;
use saw_git::history::reads::ObjectReads;
use saw_git::pushed::Introduced;
use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::beside_another::is_malware_in;
use super::{HistoryPayloads, Reading, Repair, naming_unread};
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

/// Decide how a confirmed version in history is repaired, given the paths another step already rewrites.
pub fn place_history_finding<'a>(reading: &Reading<'_>, placing: &Placing<'a>, finding: &Finding, entry: &Introduced, owned_paths: &BTreeSet<SurrogateText>, out: &mut HistoryPayloads<'a>) {
    let key = (entry.path.clone(), entry.oid.clone());
    let removes_whole = repair_for(finding).is_some_and(|change| change.action == ChangeAction::Remove);
    if foreign_path(finding).is_some() || removes_whole {
        take_out(entry, out);
        return;
    }
    let objects = reading.objects;
    let merge = naming_unread(&mut out.unread, || merge_that_alone_brought(objects, &entry.path, &entry.oid)).flatten();
    let listed = || out.judged.iter().map(|(path, _)| path).chain(owned_paths).cloned().collect();
    if let Some(merge) = merge.filter(|merge| is_malware_in(reading, merge, entry, &listed(), &mut out.unread)) {
        take_out(&Introduced { commit: merge, ..entry.clone() }, out);
        return;
    }
    let text = objects.blob_text(&entry.oid);
    let path = entry.path.with_surrogates_replaced();
    let fixes: Vec<Rc<Repair<'a>>> = match out.excise.get(&entry.path) {
        Some(known) => vec![Rc::clone(known)],
        None => vec![Rc::new(repair_checks(finding, placing)), Rc::new(code_loader_repair(&path, placing.signatures))],
    };
    for fix in fixes {
        let (Some(carries), Some(corrector), Some(text)) = (&fix.carries, &fix.corrector, &text) else { continue };
        if owned_paths.contains(&entry.path) || !carries(text) {
            continue;
        }
        let Some(cleaned) = corrector(text) else { continue };
        if !carries(&cleaned) && placing.judge.confirms(cleaned.as_bytes(), &path, false).is_none() {
            out.excise.insert(entry.path.clone(), fix);
            out.repaired.insert(key);
            return;
        }
    }
    if owned_paths.contains(&entry.path) || out.excise.contains_key(&entry.path) {
        out.manual.push(format!("{path} in {}", &entry.commit[..entry.commit.len().min(12)]));
        out.named.insert(key);
        return;
    }
    take_out(entry, out);
}

fn take_out(entry: &Introduced, out: &mut HistoryPayloads<'_>) {
    let key = (entry.path.clone(), entry.oid.clone());
    out.take_out.entry(key.clone()).or_default().insert(entry.commit.clone());
    out.repaired.insert(key);
}
