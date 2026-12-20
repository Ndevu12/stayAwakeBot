//! Records what saw carried into an open folder that git has yet to finish: a rebase stopped for
//! conflicts, with the commit it replays onto and the commits it checked that it has yet to replay.

use std::path::{Path, PathBuf};

use saw_platform::sandbox::write::{AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{Style, to_string};

use super::status::StatusRecords;

const MOST_BYTES: u64 = 64 << 20;

/// Name the file that holds a folder's record, beside the folder's status record.
fn record_path(status: &StatusRecords<'_>, repo: &Path) -> Option<PathBuf> {
    let named = status.path(repo);
    Some(status.folder.parent()?.join("carried").join(named.file_name()?))
}

/// Record a rebase saw carried into a folder: the commit it replays onto and the commits left to
/// replay. Tells whether the record was written.
pub fn remember(status: &StatusRecords<'_>, repo: &Path, onto: &str, picks: &[String]) -> bool {
    let Some(path) = record_path(status, repo) else { return false };
    let body = Value::map(vec![
        (Value::Text("onto".into()), Value::Text(onto.into())),
        (Value::Text("picks".into()), Value::list(picks.iter().map(|pick| Value::Text(pick.clone())).collect())),
    ]);
    let Ok(text) = to_string(&body, Style::LINE) else { return false };
    let Some(folder) = path.parent() else { return false };
    status.records.make_folder(folder).is_ok() && status.records.replace(&path, text.as_bytes(), Mode::AsAPlainWrite, AtALink::Refuse).is_ok()
}

fn read(status: &StatusRecords<'_>, repo: &Path) -> Option<Value> {
    let path = record_path(status, repo)?;
    let raw = status.records.read_back(&path, MOST_BYTES, AtALink::Refuse).ok()??;
    loads(&String::from_utf8_lossy(&raw)).ok()
}

/// Read the commit the rebase saw last carried into a folder replays onto, None for a folder saw
/// carried no rebase into.
pub fn carried_onto(status: &StatusRecords<'_>, repo: &Path) -> Option<String> {
    read(status, repo)?.get("onto")?.as_text().map(String::from)
}

/// Tell whether a rebase in progress in a folder is one saw carried, with nothing left to replay
/// beyond what saw checked.
pub fn carried(status: &StatusRecords<'_>, repo: &Path, onto: &str, picks: &[String]) -> bool {
    let Some(record) = read(status, repo) else { return false };
    let checked: Option<Vec<String>> = record.get("picks").and_then(|listed| listed.as_list().and_then(|listed| listed.iter().map(|pick| pick.as_text().map(String::from)).collect()));
    let Some(checked) = checked else { return false };
    record.get("onto").and_then(|found| found.as_text().map(String::from)).as_deref() == Some(onto) && checked.ends_with(picks)
}
