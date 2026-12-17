//! The record of the git settings the operator kept for each repository and of those a person
//! answered no to, each by the digest of its fingerprint, read while saw keeps records where it lies.

use std::path::{Path, PathBuf};

use saw_engine::records::Records;
use saw_git::command_typing::tables::table;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::sandbox::stores::Stores;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

const RECORD_TABLE: &str = "kept_settings_record";
const RECORD_LIMIT: usize = 1 << 20;
const KEPT: &str = "repositories";
const DECLINED: &str = "declined";

/// What the record holds for one repository: the digest the operator kept and the one a person
/// answered no to.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Recorded {
    kept: Option<String>,
    declined: Option<String>,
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
}

/// Name the record in saw's record folder.
pub fn record_path(stores: &Stores) -> PathBuf {
    table(RECORD_TABLE).iter().fold(stores.records_folder(), |path, part| path.join(part))
}

/// Read what the record holds for a repository, asking where it lies with the git a runner finds
/// on PATH from saw's empty hooks folder. Empty without a record saw keeps.
pub fn read(environment: &Environment, no_hooks: &Path, repository: &Path) -> Recorded {
    let stores = Stores::new(environment);
    let folders = Folders { empty_hooks: no_hooks.to_path_buf(), neutral: no_hooks.to_path_buf() };
    let git = Git::new(folders, environment.os_variables().clone());
    let folder = stores.records_folder();
    let Ok(text) = Records::new(&folder, &git).read_text(&record_path(&stores)) else { return Recorded::default() };
    let Some(key) = repository.to_str() else { return Recorded::default() };
    recorded_for(&first_bytes(&text), key)
}

/// Read one repository's digests from a record's text.
fn recorded_for(text: &str, key: &str) -> Recorded {
    let Ok(record) = loads(text) else { return Recorded::default() };
    let digest = |listed: &str| record.get(listed).and_then(|by_repository| digest_of(&by_repository, key));
    Recorded { kept: digest(KEPT), declined: digest(DECLINED) }
}

fn digest_of(by_repository: &Value, key: &str) -> Option<String> {
    by_repository.get(key).and_then(|digest| digest.as_text().map(String::from))
}

/// Keep the text a record holds within the most saw reads of it.
fn first_bytes(text: &str) -> String {
    let mut end = text.len().min(RECORD_LIMIT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}
