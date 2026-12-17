//! saw's record of the settings fingerprints its git stand-in read, one file per command key beside
//! the kept-settings record, each with what it was read from.

use std::path::{Path, PathBuf};

use saw_engine::records::Records;
use saw_git::folder_guard::{Fingerprint, ReadFrom};
use saw_platform::env::Environment;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::{AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{to_string, Style};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::kept_settings::{self, records_git};

const NAME_PREFIX: &str = "fingerprint-";
const RECORD_VERSION: i64 = 2;
const RECORD_LIMIT: usize = 1 << 22;
const COMPACT: Style = Style { indent: None, compact_separators: true, ensure_ascii: false };

/// A fingerprint record as saw writes it.
#[derive(Serialize)]
struct FingerprintRecord<'a> {
    version: i64,
    key: &'a str,
    landed: &'a [String],
    states: &'a [(String, String)],
    repository: &'a str,
    folder: &'a str,
    entries: &'a [Vec<String>],
}

/// Give the fingerprint read before for a command key when everything it was read from is
/// unchanged, none for a record that is missing, unreadable, not saw's or out of date.
pub(super) fn remembered_from(text: &str, key: &str) -> Option<Fingerprint> {
    let record = loads(Some(text).filter(|text| text.len() <= RECORD_LIMIT)?).ok()?;
    if !matches!(record.get("version"), Some(Value::Integer(RECORD_VERSION))) {
        return None;
    }
    let read_from = ReadFrom { key: record.get("key")?.as_text()?.to_string(), landed: texts(&record.get("landed")?)?, states: pairs(&record.get("states")?)? };
    if !read_from.still_holds(key) {
        return None;
    }
    let entries = record.get("entries")?.as_list()?.iter().map(|entry| texts(&entry)).collect::<Option<Vec<_>>>()?;
    let path = |name: &str| record.get(name).and_then(|value| value.as_text().map(PathBuf::from));
    Some(Fingerprint { repository: path("repository")?, folder: path("folder")?, entries })
}

/// Keep a fingerprint with what it was read from. Tell whether it was written.
pub fn remember(environment: &Environment, no_hooks: &Path, fingerprint: &Fingerprint, read_from: &ReadFrom) -> bool {
    let (stores, git) = (Stores::new(environment), records_git(environment, no_hooks));
    let folder = stores.records_folder();
    let records = Records::new(&folder, &git);
    let (Some(repository), Some(named_by)) = (fingerprint.repository.to_str(), fingerprint.folder.to_str()) else { return false };
    let record = FingerprintRecord {
        version: RECORD_VERSION, key: &read_from.key, landed: &read_from.landed, states: &read_from.states, repository, folder: named_by, entries: &fingerprint.entries,
    };
    let Ok(text) = to_string(&record, COMPACT) else { return false };
    let path = record_path(&stores, &read_from.key);
    path.parent().is_some_and(|parent| records.make_folder(parent).is_ok())
        && records.replace(&path, text.as_bytes(), Mode::AsAPlainWrite, AtALink::Refuse).is_ok()
}

/// Name the record of one command key: the sha256 of the key.
pub(super) fn record_path(stores: &Stores, key: &str) -> PathBuf {
    let name: String = Sha256::digest(key.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();
    kept_settings::record_path(stores).with_file_name(format!("{NAME_PREFIX}{name}.json"))
}

fn pairs(value: &Value) -> Option<Vec<(String, String)>> {
    value.as_list()?.iter().map(|pair| match texts(&pair)?.as_slice() {
        [path, state] => Some((path.clone(), state.clone())),
        _ => None,
    }).collect()
}

fn texts(value: &Value) -> Option<Vec<String>> {
    value.as_list()?.iter().map(|text| text.as_text().map(String::from)).collect()
}
