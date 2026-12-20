//! Keeps, declines and forgets the git settings of a repository in the kept-settings record, and
//! keeps the settings a checked update leaves in a folder whose settings the operator kept.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_engine::records::Records;
use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::command_typing::typed_command::take_environment;
use saw_git::folder_guard::{self, Environment as GitEnvironment, Fingerprint};
use saw_platform::env::{environment_key, Environment};
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::{AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::value_writing::dumps_with_sorted_keys;

use super::kept_settings::{self, record_key, record_path, records_git, Tables, DECLINED, KEPT};

const A_PLAIN_COMMAND: &str = "status";
const RECORD_VERSION: i64 = 1;

/// Read the fingerprint a plain git command in a folder finds, with no location variable: None for
/// no repository, or why it cannot be read.
pub fn fingerprint_of(environment: &Environment, folder: &Path) -> Result<Option<Fingerprint>, String> {
    let (unlocated, _location) = take_environment(&git_environment(environment));
    folder_guard::fingerprint(&Reads::new(&unlocated), folder, &[A_PLAIN_COMMAND.to_string()], &unlocated)
}

/// Tell whether the operator kept exactly these settings.
pub fn is_kept(environment: &Environment, found: &Fingerprint) -> bool {
    no_hooks(environment).is_some_and(|no_hooks| kept_settings::read(environment, &no_hooks, &found.repository).keeps(&found.digest()))
}

/// Record that the operator keeps these settings, no longer answered no to. Tell whether the record
/// was written.
pub fn keep(environment: &Environment, found: &Fingerprint) -> bool {
    let Some(mut tables) = read_tables(environment) else { return false };
    let key = record_key(&found.repository).code_points();
    tables.kept.insert(key.clone(), SurrogateText::Text(found.digest()));
    tables.declined.remove(&key);
    write_tables(environment, &tables)
}

/// Record that a person answered no to these settings. Tell whether the record was written.
pub fn decline(environment: &Environment, found: &Fingerprint) -> bool {
    let Some(mut tables) = read_tables(environment) else { return false };
    tables.declined.insert(record_key(&found.repository).code_points(), SurrogateText::Text(found.digest()));
    write_tables(environment, &tables)
}

/// Stop keeping a repository's settings. Tell whether any were kept and the record was written.
pub fn forget(environment: &Environment, repository: &Path) -> bool {
    let Some(mut tables) = read_tables(environment) else { return false };
    if tables.kept.remove(&record_key(repository).code_points()).is_none() {
        return false;
    }
    write_tables(environment, &tables)
}

/// Read the fingerprint of a folder's repository, none unless it starts a program and the operator
/// kept exactly it.
pub fn kept_before(environment: &Environment, folder: &Path) -> Option<Fingerprint> {
    let found = fingerprint_of(environment, folder).ok().flatten()?;
    (!found.is_empty() && is_kept(environment, &found)).then_some(found)
}

/// Record the settings a folder has after saw wrote a checked update into it, when the operator
/// kept the ones it had before. Tell whether the record changed.
pub fn keep_after_a_governed_change(environment: &Environment, folder: &Path, before: Option<&Fingerprint>) -> bool {
    let Some(before) = before else { return false };
    let Ok(Some(after)) = fingerprint_of(environment, folder) else { return false };
    if after.repository != before.repository || after.digest() == before.digest() {
        return false;
    }
    if after.is_empty() { forget(environment, &before.repository) } else { keep(environment, &after) }
}

/// Read both tables of the record, empty without a record saw reads, none without saw's empty
/// hooks folder.
fn read_tables(environment: &Environment) -> Option<Tables> {
    let no_hooks = no_hooks(environment)?;
    let (stores, git) = (Stores::new(environment), records_git(environment, &no_hooks));
    let folder = stores.records_folder();
    let text = Records::new(&folder, &git).read_text(&record_path(&stores)).ok();
    Some(text.as_deref().map(Tables::from_text).unwrap_or_default())
}

/// Write both tables to the record, replacing it whole. Tell whether it was written.
fn write_tables(environment: &Environment, tables: &Tables) -> bool {
    let Some(no_hooks) = no_hooks(environment) else { return false };
    let (stores, git) = (Stores::new(environment), records_git(environment, &no_hooks));
    let folder = stores.records_folder();
    let records = Records::new(&folder, &git);
    let name = |text: &str| Value::Text(text.to_string());
    let record = Value::map(vec![
        (name("version"), Value::Integer(RECORD_VERSION)),
        (name(KEPT), by_repository(&tables.kept)),
        (name(DECLINED), by_repository(&tables.declined)),
    ]);
    let Some(written) = dumps_with_sorted_keys(&record) else { return false };
    let path = record_path(&stores);
    path.parent().is_some_and(|parent| records.make_folder(parent).is_ok())
        && records.replace(&path, format!("{written}\n").as_bytes(), Mode::AsAPlainWrite, AtALink::Refuse).is_ok()
}

fn by_repository(table: &BTreeMap<Vec<u32>, SurrogateText>) -> Value {
    Value::map(table.iter().map(|(key, digest)| (Value::text(SurrogateText::from_code_points(key.clone())), Value::text(digest.clone()))).collect())
}

/// Find saw's empty hooks folder, which every git read runs from.
fn no_hooks(environment: &Environment) -> Option<PathBuf> {
    folder_guard::no_hooks_folder(&git_environment(environment)).ok()
}

/// Give the environment in the form the git reads take, each name spelled the way this system
/// compares names.
fn git_environment(environment: &Environment) -> GitEnvironment {
    environment.os_variables().iter()
        .map(|(name, value)| (environment_key(name).to_string_lossy().into_owned(), value.to_string_lossy().into_owned()))
        .collect()
}
