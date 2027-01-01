//! Reads an evidence folder: its accounts, each repository's bundle, push log and collection record.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_model::documents::evidence_manifest::UnlistedAccount;
use serde::Deserialize;

use super::push_log::{LoggedPush, read_push_log};

/// The ending of a repository's push log file.
const PUSH_LOG: &str = ".pushlog.json";

/// The ending of a repository's collection record.
const COLLECT_RECORD: &str = ".collect.json";

/// The ending of a repository's copy.
const BUNDLE: &str = ".bundle";

/// One repository the evidence holds.
pub struct CollectedRepository {
    pub account: String,
    pub name: String,
    /// The bundle, None for a repository with no commits.
    pub bundle: Option<PathBuf>,
    pub log: Vec<LoggedPush>,
    pub unretrievable: Vec<String>,
    /// Why the repository's evidence cannot be checked, None when it is whole.
    pub not_checked: Option<String>,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    accounts: Vec<String>,
    #[serde(default)]
    unlisted_accounts: Vec<UnlistedAccount>,
}

#[derive(Deserialize)]
struct CollectionRecord {
    #[serde(default)]
    unretrievable: Vec<String>,
    #[serde(default)]
    empty_repository: bool,
    #[serde(default)]
    failure: Option<String>,
}

/// Give the accounts the manifest names, or each account folder when it names none, and the accounts
/// whose repositories could not be listed.
pub fn accounts(evidence: &Path) -> Result<(Vec<String>, Vec<UnlistedAccount>), String> {
    let manifest = evidence.join("manifest.json");
    if manifest.is_file() {
        let read: Manifest = serde_json::from_str(&read_text(&manifest)?).map_err(|error| format!("{}: {error}", manifest.display()))?;
        if !read.accounts.is_empty() {
            return Ok((read.accounts, read.unlisted_accounts));
        }
    }
    Ok((account_folders(evidence)?, Vec::new()))
}

/// Give each account folder the evidence holds, in name order.
pub fn account_folders(evidence: &Path) -> Result<Vec<String>, String> {
    let mut folders = Vec::new();
    for (name, path) in entries(evidence)? {
        if fs::metadata(&path).map_err(|error| format!("{}: {error}", path.display()))?.is_dir() {
            folders.push(name);
        }
    }
    folders.sort();
    Ok(folders)
}

/// Read every repository an account's folder holds any evidence file of, none left out.
pub fn repositories(evidence: &Path, account: &str) -> Result<Vec<CollectedRepository>, String> {
    let folder = evidence.join(account);
    let file_names: Vec<String> = entries(&folder)?.into_iter().map(|(name, _)| name).collect();
    let names: BTreeSet<String> = file_names.iter().filter_map(|file| [PUSH_LOG, COLLECT_RECORD, BUNDLE].iter().find_map(|ending| file.strip_suffix(ending))).map(String::from).collect();
    Ok(names.into_iter().map(|name| repository(&folder, account, name)).collect())
}

fn repository(folder: &Path, account: &str, name: String) -> CollectedRepository {
    let mut repository = CollectedRepository { account: account.to_string(), name, bundle: None, log: Vec::new(), unretrievable: Vec::new(), not_checked: None };
    let record_text = read_text(&folder.join(format!("{}{COLLECT_RECORD}", repository.name)));
    let Some(record) = record_text.ok().and_then(|text| serde_json::from_str::<CollectionRecord>(&text).ok()) else {
        repository.not_checked = Some("its collection record is missing or unreadable".into());
        return repository;
    };
    repository.unretrievable = record.unretrievable;
    if let Some(failure) = record.failure {
        repository.not_checked = Some(format!("collection failed: {failure}"));
        return repository;
    }
    match read_text(&folder.join(format!("{}{PUSH_LOG}", repository.name))).ok().map(|text| read_push_log(&text)) {
        Some(Ok(log)) => repository.log = log,
        _ => {
            repository.not_checked = Some("its push log is missing or unreadable".into());
            return repository;
        }
    }
    repository.bundle = Some(folder.join(format!("{}{BUNDLE}", repository.name))).filter(|bundle| bundle.is_file());
    if repository.bundle.is_none() && !record.empty_repository {
        repository.not_checked = Some("its copy is missing".into());
    } else if repository.bundle.is_none() && !repository.log.is_empty() {
        repository.not_checked = Some("it was collected as holding no commits, yet its push log holds pushes".into());
    }
    repository
}

/// Give every entry a folder lists by name and path, or the first that could not be read.
fn entries(folder: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).map_err(|error| format!("{}: {error}", folder.display()))? {
        let entry = entry.map_err(|error| format!("{}: an entry could not be read: {error}", folder.display()))?;
        let name = entry.file_name().into_string().map_err(|name| format!("{}: {} is not a name saw wrote", folder.display(), name.to_string_lossy()))?;
        found.push((name, entry.path()));
    }
    Ok(found)
}

fn read_text(file: &Path) -> Result<String, String> {
    fs::read_to_string(file).map_err(|error| format!("{}: {error}", file.display()))
}
