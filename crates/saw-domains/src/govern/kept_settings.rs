//! The records of the git settings the operator kept, a person answered no to, and a caller no one
//! watches was told about, each by its fingerprint's digest, kept only where saw keeps records.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use saw_engine::records::Records;
use saw_git::command_typing::tables::table;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::os_text::os_text;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::{AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{to_string, Style};
use serde::Serialize;

const RECORD_TABLE: &str = "kept_settings_record";
const RECORD_LIMIT: usize = 1 << 20;
pub(super) const KEPT: &str = "repositories";
pub(super) const DECLINED: &str = "declined";
const TOLD_FILE: &str = "told-settings.json";
const TOLD: &str = "told";
const RECORD_VERSION: i64 = 2;
const A_DAY: u64 = 24 * 60 * 60;
const MOST_TOLD: usize = 4096;
const COMPACT: Style = Style { indent: None, compact_separators: true, ensure_ascii: false };

/// What the record holds for one repository: the digest the operator kept, the one a person
/// answered no to, and the one a caller no one watches was told about.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Recorded {
    kept: Option<String>,
    declined: Option<String>,
    told: Option<Told>,
}

/// One repository's tell: the digest told about and the second it was told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Told {
    digest: String,
    at: u64,
}

impl Recorded {
    /// Tell whether the operator kept the settings with this digest.
    pub fn keeps(&self, digest: &str) -> bool {
        self.kept.as_deref() == Some(digest)
    }

    /// Tell whether a person answered no to the settings with this digest.
    pub fn declined(&self, digest: &str) -> bool {
        self.declined.as_deref() == Some(digest)
    }

    /// Tell whether a terminal was told about the settings with this digest in the last day, never
    /// for a tell dated ahead of the clock.
    pub fn told(&self, digest: &str) -> bool {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|since| since.as_secs()).unwrap_or(0);
        self.told.as_ref().is_some_and(|told| told.digest == digest && told.at <= now && now - told.at < A_DAY)
    }
}

/// Name the record in saw's record folder.
pub fn record_path(stores: &Stores) -> PathBuf {
    table(RECORD_TABLE).iter().fold(stores.records_folder(), |path, part| path.join(part))
}

/// Read what the record holds for a repository, asking where it lies with the git a runner finds
/// on PATH from saw's empty hooks folder. Empty without a record saw keeps.
pub fn read(environment: &Environment, no_hooks: &Path, repository: &Path) -> Recorded {
    let (stores, git) = (Stores::new(environment), records_git(environment, no_hooks));
    let folder = stores.records_folder();
    let mut texts = Records::new(&folder, &git).read_texts(&[record_path(&stores), told_path(&stores)]).into_iter().map(Result::ok);
    let (kept, told) = (texts.next().flatten(), texts.next().flatten());
    recorded_from(kept.as_deref(), told.as_deref(), repository)
}

/// Name the told record in saw's record folder, beside the kept-settings record.
fn told_path(stores: &Stores) -> PathBuf {
    record_path(stores).with_file_name(TOLD_FILE)
}

/// Read one repository's digests from the texts of the kept-settings and told records.
fn recorded_from(kept_text: Option<&str>, told_text: Option<&str>, repository: &Path) -> Recorded {
    let key = record_key(repository).code_points();
    let told = repository.to_str().and_then(|name| told_text.and_then(told_from).and_then(|mut record| record.remove(name)));
    let tables = kept_text.map(Tables::from_text).unwrap_or_default();
    let digest = |table: &BTreeMap<Vec<u32>, SurrogateText>| table.get(&key).and_then(|digest| digest.as_str().map(String::from));
    Recorded { kept: digest(&tables.kept), declined: digest(&tables.declined), told }
}

/// Give the key a repository is recorded under: its folder's text, each byte not UTF-8 kept apart.
pub fn record_key(repository: &Path) -> SurrogateText {
    os_text(repository.as_os_str())
}

/// The record's digests the operator kept and a person answered no to, each by repository key.
#[derive(Debug, Default)]
pub(super) struct Tables {
    pub kept: BTreeMap<Vec<u32>, SurrogateText>,
    pub declined: BTreeMap<Vec<u32>, SurrogateText>,
}

impl Tables {
    /// Read both tables from a record's text, each entry not text by text left out.
    pub fn from_text(text: &str) -> Tables {
        let Ok(record) = loads(&first_bytes(text)) else { return Tables::default() };
        let table = |listed: &str| -> BTreeMap<Vec<u32>, SurrogateText> {
            let Some(entries) = record.get(listed).and_then(|by_repository| by_repository.as_map().cloned()) else { return BTreeMap::new() };
            entries.iter().filter_map(|(repository, digest)| Some((repository.to_surrogate_text()?.code_points(), digest.to_surrogate_text()?))).collect()
        };
        Tables { kept: table(KEPT), declined: table(DECLINED) }
    }
}

/// Record that a caller no one watches was told about a repository's settings with this digest.
/// Tell whether the record was written.
pub fn record_told(environment: &Environment, no_hooks: &Path, repository: &Path, digest: &str) -> bool {
    let (stores, git) = (Stores::new(environment), records_git(environment, no_hooks));
    let folder = stores.records_folder();
    let records = Records::new(&folder, &git);
    let Some(key) = repository.to_str() else { return false };
    let mut by_repository = records.read_text(&told_path(&stores)).ok().and_then(|text| told_from(&text)).unwrap_or_default();
    if by_repository.len() >= MOST_TOLD {
        by_repository.clear();
    }
    let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|since| since.as_secs()).unwrap_or(0);
    by_repository.insert(key.to_string(), Told { digest: digest.to_string(), at });
    let Ok(text) = to_string(&ToldRecord { version: RECORD_VERSION, told: by_repository }, COMPACT) else { return false };
    let path = told_path(&stores);
    path.parent().is_some_and(|parent| records.make_folder(parent).is_ok())
        && records.replace(&path, text.as_bytes(), Mode::AsAPlainWrite, AtALink::Refuse).is_ok()
}

/// Read the told record's digests by repository, none for a record saw did not write.
fn told_from(text: &str) -> Option<BTreeMap<String, Told>> {
    let record = loads(&first_bytes(text)).ok()?;
    if !matches!(record.get("version"), Some(Value::Integer(RECORD_VERSION))) {
        return None;
    }
    let told = record.get(TOLD)?;
    told.as_map()?.iter().map(|(repository, told)| {
        let at = match told.get("at")? { Value::Integer(at) => u64::try_from(at).ok()?, _ => return None };
        Some((repository.as_text()?.to_string(), Told { digest: told.get("digest")?.as_text()?.to_string(), at }))
    }).collect()
}

/// The told record as saw writes it.
#[derive(Serialize)]
struct ToldRecord {
    version: i64,
    told: BTreeMap<String, Told>,
}

/// Build the git that tells whether saw keeps records where they lie, run from saw's empty hooks folder.
pub fn records_git(environment: &Environment, no_hooks: &Path) -> Git {
    let folders = Folders { empty_hooks: no_hooks.to_path_buf(), neutral: no_hooks.to_path_buf() };
    Git::new(folders, environment.os_variables().clone())
}

/// Keep the text a record holds within the most saw reads of it.
fn first_bytes(text: &str) -> String {
    let mut end = text.len().min(RECORD_LIMIT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}
