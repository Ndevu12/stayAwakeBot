//! Reads an evidence folder: its accounts, each repository's bundle, push log and collection record.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::push_log::{LoggedPush, read_push_log};

/// The ending of a repository's push log file.
const PUSH_LOG: &str = ".pushlog.json";

/// One repository the evidence holds.
pub struct CollectedRepository {
    pub account: String,
    pub name: String,
    /// The bundle, None for a repository with no commits.
    pub bundle: Option<PathBuf>,
    pub log: Vec<LoggedPush>,
    pub unretrievable: Vec<String>,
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

/// Read every repository an account's folder holds a push log for.
pub fn repositories(evidence: &Path, account: &str) -> Result<Vec<CollectedRepository>, String> {
    let folder = evidence.join(account);
    let listed = fs::read_dir(&folder).map_err(|error| format!("{}: {error}", folder.display()))?;
    let names: BTreeSet<String> = listed.filter_map(Result::ok).filter_map(|entry| entry.file_name().into_string().ok()?.strip_suffix(PUSH_LOG).map(String::from)).collect();
    names.into_iter().map(|name| repository(&folder, account, name)).collect()
}

fn repository(folder: &Path, account: &str, name: String) -> Result<CollectedRepository, String> {
    let log_file = folder.join(format!("{name}{PUSH_LOG}"));
    let log = read_push_log(&read_text(&log_file)?).map_err(|error| format!("{}: {error}", log_file.display()))?;
    let record_file = folder.join(format!("{name}.collect.json"));
    let record: CollectionRecord = serde_json::from_str(&read_text(&record_file)?).map_err(|error| format!("{}: {error}", record_file.display()))?;
    let bundle = Some(folder.join(format!("{name}.bundle"))).filter(|bundle| bundle.is_file());
    Ok(CollectedRepository { account: account.to_string(), name, bundle, log, unretrievable: record.unretrievable })
}

fn read_text(file: &Path) -> Result<String, String> {
    fs::read_to_string(file).map_err(|error| format!("{}: {error}", file.display()))
}
