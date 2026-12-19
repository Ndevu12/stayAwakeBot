//! Records who made each run folder in saw's disk scratch folder, and removes the folders of runs that are gone.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use saw_utils::data_value::Value;
use saw_utils::json::document::Document;
use saw_utils::json::ordered::Ordered;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{Style, to_string};

use super::{RECORD, ROOT_PREFIX};
use crate::processes::identity::{Reading, identify};

const MOST_RECORD_BYTES: u64 = 4096;

/// What became of the process that made a run folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunProcess {
    Gone,
    StartedAt(i64),
    Unknown,
}

/// Write the record of the process making a run folder: its id, account and start time.
pub(super) fn write_run_record(folder: &Path) {
    let pid = crate::programs::process_id();
    let mut fields = vec![("version".to_string(), Document::Number(1u64.into())), ("pid".to_string(), Document::Number(u64::from(pid).into()))];
    if let Some(uid) = super::user_id() {
        fields.push(("uid".to_string(), Document::Number(u64::from(uid).into())));
    }
    if let RunProcess::StartedAt(start_time) = system_run_process(pid) {
        fields.push(("start_time".to_string(), Document::Number(start_time.into())));
    }
    if let Ok(text) = to_string(&Document::Object(Ordered(fields)), Style::INDENTED) {
        let _ = fs::write(folder.join(RECORD), text + "\n");
    }
}

/// Read what became of a process from the system, Unknown when the system cannot be trusted to say.
pub fn system_run_process(pid: u32) -> RunProcess {
    let (own, own_reading) = identify(crate::programs::process_id());
    if own_reading != Reading::Running || own.is_none() {
        return RunProcess::Unknown;
    }
    match identify(pid) {
        (Some(found), Reading::Running) => RunProcess::StartedAt(found.start_time),
        (_, Reading::Gone) => RunProcess::Gone,
        _ => RunProcess::Unknown,
    }
}

/// Remove the run folders directly in a folder whose record names this account and a process now gone or replaced, and give those removed.
pub fn remove_gone_runs(folder: &Path, uid: u32, run_process: &dyn Fn(u32) -> RunProcess) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(folder) else { return Vec::new() };
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_run_folder = entry.file_name().to_str().is_some_and(|name| name.starts_with(ROOT_PREFIX));
        let is_plain_folder = fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_dir());
        if !(is_run_folder && is_plain_folder) {
            continue;
        }
        let Some((pid, recorded_uid, start_time)) = run_record(&path.join(RECORD)) else { continue };
        let gone = match run_process(pid) {
            RunProcess::Gone => true,
            RunProcess::StartedAt(started) => started != start_time,
            RunProcess::Unknown => false,
        };
        if recorded_uid == uid && gone && super::remove_tree(&path).is_empty() {
            removed.push(path);
        }
    }
    removed
}

/// Read a run record's process id, account and start time, None for a record that is a link, too large or lacks any of them.
fn run_record(record: &Path) -> Option<(u32, u32, i64)> {
    fs::symlink_metadata(record).ok().filter(|found| found.file_type().is_file() && found.len() <= MOST_RECORD_BYTES)?;
    let mut text = String::new();
    fs::File::open(record).ok()?.take(MOST_RECORD_BYTES).read_to_string(&mut text).ok()?;
    let read = loads(&text).ok()?;
    let number = |key: &str| match read.get(key) {
        Some(Value::Integer(number)) => Some(number),
        _ => None,
    };
    Some((u32::try_from(number("pid")?).ok()?, u32::try_from(number("uid")?).ok()?, number("start_time")?))
}
