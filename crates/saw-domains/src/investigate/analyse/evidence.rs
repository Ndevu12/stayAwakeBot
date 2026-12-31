//! Reads an evidence folder: its accounts, each repository's bundle, push log and collection record.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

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

/// Give the accounts the manifest names, or each account folder when it names none.
pub fn accounts(evidence: &Path) -> Result<Vec<String>, String> {
    let manifest = evidence.join("manifest.json");
    if manifest.is_file() {
        let read: Manifest = serde_json::from_str(&read_text(&manifest)?).map_err(|error| format!("{}: {error}", manifest.display()))?;
        if !read.accounts.is_empty() {
            return Ok(read.accounts);
        }
    }
    account_folders(evidence)
}

/// Give each account folder the evidence holds, in name order.
pub fn account_folders(evidence: &Path) -> Result<Vec<String>, String> {
    let listed = fs::read_dir(evidence).map_err(|error| format!("{}: {error}", evidence.display()))?;
    let mut folders: Vec<String> = listed.filter_map(Result::ok).filter(|entry| entry.path().is_dir()).filter_map(|entry| entry.file_name().into_string().ok()).collect();
    folders.sort();
    Ok(folders)
}

/// Read every repository an account's folder holds any evidence file of, none left out.
pub fn repositories(evidence: &Path, account: &str) -> Result<Vec<CollectedRepository>, String> {
    let folder = evidence.join(account);
    let listed = fs::read_dir(&folder).map_err(|error| format!("{}: {error}", folder.display()))?;
    let file_names: Vec<String> = listed.filter_map(Result::ok).filter_map(|entry| entry.file_name().into_string().ok()).collect();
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

fn read_text(file: &Path) -> Result<String, String> {
    fs::read_to_string(file).map_err(|error| format!("{}: {error}", file.display()))
}
