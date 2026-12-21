//! The operator's answers about files added beside a payload, kept between `saw fix amend` runs,
//! and the saving and putting back of everything amend keeps for a repository.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use saw_platform::env::Environment;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde::Serialize;

use super::arrival_record::RECORD_NAME;
use super::record_files::{FORMAT, in_our_format, is_object_id, object_ids, read_document, records_below, state_dir, text, write_bytes, write_document};

/// The name of the file the decisions are kept in.
pub const DECIDED_NAME: &str = "decided.json";
/// The operator kept the file.
pub const KEEP_DECISION: &str = "keep";
/// The operator took the file out.
pub const TAKE_OUT_DECISION: &str = "take-out";

/// The operator's answer for one file added beside a payload, with the ids its delivery commit has
/// had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub path: SurrogateText,
    pub blob: String,
    pub forms: Vec<String>,
    pub decision: String,
}

/// Read one stored decision.
fn decision(raw: &Value) -> Option<Decision> {
    raw.as_map()?;
    let path = text(raw.get("path")).filter(|path| !path.view().is_empty())?;
    let blob = raw.get("blob").filter(is_object_id)?.as_text()?.to_string();
    let forms = object_ids(raw.get("forms")).filter(|forms| !forms.is_empty())?;
    let decision = raw.get("decision").and_then(|it| it.as_text().map(str::to_string)).filter(|it| it == KEEP_DECISION || it == TAKE_OUT_DECISION)?;
    Some(Decision { path, blob, forms, decision })
}

/// Read the decisions kept for one repository.
pub fn read_decisions(env: &Environment, slug: &str) -> (Vec<Decision>, bool) {
    let source = state_dir(env, slug).join(DECIDED_NAME);
    match fs::symlink_metadata(&source) {
        Ok(found) if found.file_type().is_symlink() => return (Vec::new(), false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), true),
        _ => {}
    }
    let read = read_document(&source).filter(|document| document.as_map().is_some() && in_our_format(document));
    let Some(listed) = read.and_then(|document| document.get("decisions")).and_then(|listed| listed.as_list().cloned()) else {
        return (Vec::new(), false);
    };
    match listed.iter().map(|item| decision(&item)).collect::<Option<Vec<_>>>() {
        Some(decisions) => (decisions, true),
        None => (Vec::new(), false),
    }
}

/// The stored form of one decision, its keys in order.
#[derive(Serialize)]
struct StoredDecision<'d> {
    blob: &'d str,
    decision: &'d str,
    forms: &'d [String],
    path: &'d SurrogateText,
}

/// The stored form of the decisions file, its keys in order.
#[derive(Serialize)]
struct StoredDecisions<'d> {
    decisions: Vec<StoredDecision<'d>>,
    format: i64,
}

/// Write the decisions kept for one repository in one step.
fn replace_decisions(env: &Environment, slug: &str, decisions: &[Decision]) -> bool {
    let stored = decisions.iter().map(|it| StoredDecision { blob: &it.blob, decision: &it.decision, forms: &it.forms, path: &it.path });
    write_document(&state_dir(env, slug).join(DECIDED_NAME), &StoredDecisions { decisions: stored.collect(), format: FORMAT })
}

/// Add decisions to those kept for one repository, a later answer for the same file and blob
/// replaces the earlier one in its place.
pub fn add_decisions(env: &Environment, slug: &str, decisions: &[Decision]) -> bool {
    let (earlier, read) = read_decisions(env, slug);
    if !read {
        return false;
    }
    let mut merged: Vec<Decision> = Vec::new();
    for decision in earlier.into_iter().chain(decisions.iter().cloned()) {
        match merged.iter_mut().find(|kept| kept.path == decision.path && kept.blob == decision.blob) {
            Some(kept) => *kept = decision,
            None => merged.push(decision),
        }
    }
    replace_decisions(env, slug, &merged)
}

/// Replace the decisions kept for one repository.
pub fn keep_decisions(env: &Environment, slug: &str, decisions: &[Decision]) -> bool {
    replace_decisions(env, slug, decisions)
}

/// The files of one repository's amend state that are regular files, decisions first.
fn state_files(env: &Environment, slug: &str) -> Option<Vec<PathBuf>> {
    let root = state_dir(env, slug);
    Some(std::iter::once(root.join(DECIDED_NAME)).chain(records_below(&root, RECORD_NAME)?).collect())
}

/// Read the decisions and records one repository's runs keep.
pub fn saved_state(env: &Environment, slug: &str) -> Option<BTreeMap<PathBuf, Vec<u8>>> {
    let mut saved = BTreeMap::new();
    for path in state_files(env, slug)? {
        if fs::metadata(&path).is_ok_and(|found| found.is_file()) {
            saved.insert(path.clone(), fs::read(&path).ok()?);
        }
    }
    Some(saved)
}

/// Put the decisions and records back as `saved_state` read them.
pub fn put_back(env: &Environment, slug: &str, saved: &BTreeMap<PathBuf, Vec<u8>>) -> bool {
    let Some(present) = state_files(env, slug) else { return false };
    for path in present {
        if !saved.contains_key(&path) && fs::metadata(&path).is_ok_and(|found| found.is_file()) && fs::remove_file(&path).is_err() {
            return false;
        }
    }
    saved.iter().all(|(path, body)| write_bytes(path, body))
}
