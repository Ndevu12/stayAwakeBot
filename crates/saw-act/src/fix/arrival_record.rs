//! The files added beside a removed payload that nobody decided, kept in saw's own state between
//! `saw fix amend` runs.

use std::fs;
use std::path::{Path, PathBuf};

use saw_model::fix_report::questions::{ArrivedFile, DeliveryQuestion};
use saw_platform::env::Environment;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde::Serialize;

use super::record_files::{FORMAT, in_our_format, is_object_id, object_ids, read_document, records_below, state_dir, text, texts, write_document};

/// The name of the record kept in one run's folder.
pub const RECORD_NAME: &str = "arrivals.json";

/// One record file and the deliveries it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub source: PathBuf,
    pub deliveries: Vec<DeliveryQuestion>,
}

/// Read one recorded delivery.
fn delivery(raw: &Value) -> Option<DeliveryQuestion> {
    raw.as_map()?;
    let commit = raw.get("commit").filter(is_object_id)?;
    let date = text(raw.get("date"))?;
    let subject = text(raw.get("subject"))?;
    let removing = texts(raw.get("removing"))?;
    let listed = raw.get("files").and_then(|files| files.as_list().cloned())?;
    let known_as = match raw.get("known_as") {
        None => Vec::new(),
        some => object_ids(some)?,
    };
    let mut files = Vec::new();
    for item in listed.iter() {
        item.as_map()?;
        let path = text(item.get("path")).filter(|path| !path.view().is_empty())?;
        let blob = item.get("blob").filter(is_object_id)?;
        files.push(ArrivedFile { path, blob: blob.as_text()?.to_string() });
    }
    Some(DeliveryQuestion { commit: commit.as_text()?.to_string(), date, subject, removing, files, recorded: true, known_as, ..Default::default() })
}

/// Read one record file.
fn read(source: &Path) -> Option<Vec<DeliveryQuestion>> {
    let document = read_document(source)?;
    document.as_map()?;
    if !in_our_format(&document) {
        return None;
    }
    let listed = document.get("deliveries")?.as_list()?.clone();
    listed.iter().map(|item| delivery(&item)).collect()
}

/// Read every record kept for one repository.
pub fn read_all(env: &Environment, slug: &str) -> (Vec<Record>, Vec<PathBuf>) {
    let root = state_dir(env, slug);
    let Some(sources) = records_below(&root, RECORD_NAME) else { return (Vec::new(), vec![root]) };
    let (mut records, mut unreadable) = (Vec::new(), Vec::new());
    for source in sources {
        match read(&source) {
            Some(deliveries) => records.push(Record { source, deliveries }),
            None => unreadable.push(source),
        }
    }
    (records, unreadable)
}

/// The stored form of one arrived file, its keys in order.
#[derive(Serialize)]
struct StoredFile<'q> {
    blob: &'q str,
    path: &'q SurrogateText,
}

/// The stored form of one delivery, its keys in order.
#[derive(Serialize)]
struct StoredDelivery<'q> {
    commit: &'q str,
    date: &'q SurrogateText,
    files: Vec<StoredFile<'q>>,
    known_as: &'q [String],
    removing: &'q [SurrogateText],
    subject: &'q SurrogateText,
}

/// The stored form of a record file, its keys in order.
#[derive(Serialize)]
struct StoredRecord<'q> {
    deliveries: Vec<StoredDelivery<'q>>,
    format: i64,
}

/// Write a record file in one step.
fn replace_record(target: &Path, deliveries: &[DeliveryQuestion]) -> bool {
    let stored = deliveries.iter().map(|question| StoredDelivery {
        commit: &question.commit,
        date: &question.date,
        files: question.files.iter().map(|file| StoredFile { blob: &file.blob, path: &file.path }).collect(),
        known_as: &question.known_as,
        removing: &question.removing,
        subject: &question.subject,
    });
    write_document(target, &StoredRecord { deliveries: stored.collect(), format: FORMAT })
}

/// Keep each item once, in first-seen order.
fn each_once<T: PartialEq + Clone>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut kept: Vec<T> = Vec::new();
    for item in items {
        if !kept.contains(&item) {
            kept.push(item);
        }
    }
    kept
}

/// Combine two delivery lists, each file of each commit once.
fn merged(earlier: Vec<DeliveryQuestion>, later: &[DeliveryQuestion]) -> Vec<DeliveryQuestion> {
    let mut out: Vec<DeliveryQuestion> = Vec::new();
    for question in earlier.into_iter().chain(later.iter().cloned()) {
        let Some(known) = out.iter_mut().find(|known| known.commit == question.commit) else {
            out.push(question);
            continue;
        };
        *known = DeliveryQuestion {
            commit: known.commit.clone(),
            date: known.date.clone(),
            subject: known.subject.clone(),
            removing: known.removing.clone(),
            files: each_once(known.files.iter().chain(&question.files).cloned()),
            recorded: true,
            known_as: each_once(known.known_as.iter().chain(&question.known_as).cloned()),
            ..Default::default()
        };
    }
    out
}

/// Add deliveries to the record kept in one run's folder.
pub fn write(folder: &Path, deliveries: &[DeliveryQuestion]) -> Option<PathBuf> {
    let target = folder.join(RECORD_NAME);
    let earlier = match fs::metadata(&target) {
        Ok(_) => read(&target)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return None,
    };
    replace_record(&target, &merged(earlier, deliveries)).then_some(target)
}

/// Replace what a record holds, removing the record when nothing is left.
pub fn keep_only(record: &Record, deliveries: &[DeliveryQuestion]) -> bool {
    let remaining: Vec<DeliveryQuestion> = deliveries.iter().filter(|question| !question.files.is_empty()).cloned().collect();
    if !remaining.is_empty() {
        return replace_record(&record.source, &remaining);
    }
    match fs::remove_file(&record.source) {
        Ok(()) => true,
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}
