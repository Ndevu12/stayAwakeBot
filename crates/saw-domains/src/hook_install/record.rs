//! Writes the record of what `saw hook install` put in place: the `saw`, the config and every hooks
//! folder it wrote into.

use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::files::{read_regular, Follow};
use saw_platform::sandbox::write::{self, AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;

use super::Installing;
use crate::host::mechanism::git_hooks::{hook_install_record, installed_hooks_folders, recorded_hook_install, SawsHookInstall};
use saw_platform::files::presence::is_link;

/// The key of the operator's hooks folders saw wrote into.
const HOOKS_WRITTEN: &str = "hooks_written";

/// Record the `saw`, the config, the template hooks folder and the folders git runs every
/// repository's hooks from, keeping the folders written into. Tells whether it reads back.
pub fn declare(environment: &Environment, saw: &str, config: Option<&str>, hooks: &Path, hooks_folders: &[PathBuf]) -> bool {
    let record = hook_install_record(environment);
    let text_of = |path: &Path| Value::Text(path.display().to_string());
    let mut entries = vec![
        (Value::Text("saw".into()), Value::Text(saw.into())),
        (Value::Text("config".into()), config.map_or(Value::Null, |config| Value::Text(config.into()))),
        (Value::Text("hooks".into()), text_of(hooks)),
    ];
    if !hooks_folders.is_empty() {
        entries.push((Value::Text("hooks_folders".into()), Value::list(hooks_folders.iter().map(|folder| text_of(folder)).collect())));
    }
    let given = hooks_written(environment);
    if !given.is_empty() {
        entries.push((Value::Text(HOOKS_WRITTEN.into()), Value::list(given.iter().map(|folder| text_of(folder)).collect())));
    }
    if !written(&record, &Value::map(entries)) {
        return false;
    }
    let expected = SawsHookInstall { saw: saw.to_string(), config: config.map(str::to_string) };
    let into = document(&record).and_then(|data| data.get("hooks")).and_then(|value| value.as_text().map(PathBuf::from));
    recorded_hook_install(&record) == Some(expected) && into.as_deref() == Some(hooks) && installed_hooks_folders(&record) == hooks_folders
}

/// Add hooks folders saw's hooks were written into to the record. Tells whether it reads back
/// with them.
pub fn remember_hooks_written(environment: &Environment, folders: &[PathBuf]) -> bool {
    if folders.is_empty() {
        return true;
    }
    let record = hook_install_record(environment);
    let Some(data) = document(&record) else { return false };
    let mut held: Vec<String> = hooks_written(environment).iter().map(|folder| folder.display().to_string()).collect();
    for folder in folders.iter().map(|folder| folder.display().to_string()) {
        if !held.contains(&folder) {
            held.push(folder);
        }
    }
    let listed = Value::list(held.iter().map(|folder| Value::Text(folder.clone())).collect());
    let mut entries: Vec<(Value, Value)> = data.as_map().map(|map| map.iter().collect()).unwrap_or_default();
    match entries.iter_mut().find(|(key, _)| key.as_text() == Some(HOOKS_WRITTEN)) {
        Some(entry) => entry.1 = listed,
        None => entries.push((Value::Text(HOOKS_WRITTEN.into()), listed)),
    }
    written(&record, &Value::map(entries)) && hooks_written(environment).iter().map(|folder| folder.display().to_string()).collect::<Vec<_>>() == held
}

/// List the operator's hooks folders `saw hook install` wrote saw's hooks into, each absolute.
pub fn hooks_written(environment: &Environment) -> Vec<PathBuf> {
    let Some(held) = document(&hook_install_record(environment)).and_then(|data| data.get(HOOKS_WRITTEN)) else { return Vec::new() };
    let Some(folders) = held.as_list() else { return Vec::new() };
    folders.iter().filter_map(|folder| folder.as_text().map(PathBuf::from)).filter(|folder| folder.is_absolute()).collect()
}

/// Remove the record of what was installed and the list of repositories saw's hooks were given.
pub fn forget(context: &Installing<'_>) {
    let _ = write::remove_file(&hook_install_record(context.account.environment));
    let cache = context.scan_cache();
    let folder = context.records_folder();
    if super::records(&folder, context.account).kept_for(&cache).is_ok() {
        let _ = write::remove_file(&cache);
    }
}

/// Record what install put in place, and every hooks folder of the operator's it wrote into. Tells
/// whether the record reads back.
pub fn record_what_was_written(context: &Installing<'_>, hooks: &Path, hooks_folder: Option<&Path>, folders_recorded: bool) -> bool {
    let mut held = installed_hooks_folders(&hook_install_record(context.account.environment));
    if let Some(settled) = hooks_folder.filter(|settled| !held.iter().any(|folder| saw_platform::files::same_place(settled, folder))) {
        held.push(settled.to_path_buf());
    }
    declare(context.account.environment, &context.saw, context.config.as_deref(), hooks, &held) && folders_recorded
}

/// The operator's hooks folders an install changes, each recorded before saw first changes it.
pub struct WrittenFolders {
    hooks: PathBuf,
    pub recorded: bool,
}

impl WrittenFolders {
    /// Start the record of the folders written into, for an install into a template hooks folder.
    pub fn new(hooks: PathBuf) -> WrittenFolders {
        WrittenFolders { hooks, recorded: true }
    }

    /// Record a folder about to be changed. Tells whether it is recorded.
    pub fn append(&mut self, context: &Installing<'_>, folder: &Path) -> bool {
        let environment = context.account.environment;
        let record = hook_install_record(environment);
        let declared = recorded_hook_install(&record).is_some()
            || declare(environment, &context.saw, context.config.as_deref(), &self.hooks, &installed_hooks_folders(&record));
        let recorded = declared && remember_hooks_written(environment, &[folder.to_path_buf()]);
        self.recorded &= recorded;
        recorded
    }
}

/// Write the record in one step.
fn written(record: &Path, data: &Value) -> bool {
    dumps(data).is_some_and(|text| write::replace(record, text.as_bytes(), Mode::AsAPlainWrite, AtALink::Refuse).is_ok())
}

/// Read the record as main reads it: a mapping naming an absolute `saw`, none for a link.
fn document(record: &Path) -> Option<Value> {
    if is_link(record) {
        return None;
    }
    let text = String::from_utf8(read_regular(record, u64::MAX, Follow::Links, None).ok()?).ok()?;
    let data = loads(&text).ok()?;
    data.as_map()?;
    data.get("saw").and_then(|saw| saw.as_text().map(|saw| Path::new(saw).is_absolute())).filter(|absolute| *absolute)?;
    Some(data)
}
