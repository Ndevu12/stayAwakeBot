//! Reads the hooks set in the global git settings, and tells saw's own hook from any other.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::files::{path_of_value, read_regular, Follow};
use saw_platform::sandbox::stores::Stores;
use saw_utils::characters::lowercase_text;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::program_text::stripped;
use saw_utils::shell_words::quote;

/// The git events saw's hooks run on.
pub const SAWS_HOOK_EVENTS: &[&str] = &["post-checkout", "post-merge", "post-rewrite", "pre-push"];

/// What `saw hook install` recorded: the `saw` program its hooks run, and the operator
/// configuration they pass, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SawsHookInstall {
    pub saw: String,
    pub config: Option<String>,
}

/// Name the file `saw hook install` records what it installed in. Takes the environment. Returns it.
pub fn hook_install_record(env: &Environment) -> PathBuf {
    Stores::new(env).hook_install()
}

/// Read what `saw hook install` recorded. Takes the record's path. Returns it, or None when nothing
/// usable is recorded there, the record being a link included.
pub fn recorded_hook_install(record: &Path) -> Option<SawsHookInstall> {
    let (data, saw) = hook_install_document(record)?;
    let config = data.get("config").and_then(|value| value.as_text().map(str::to_string)).filter(|text| Path::new(text).is_absolute());
    Some(SawsHookInstall { saw, config })
}

/// Name the hooks folder the last `saw hook install` wrote into: the absolute one its record names,
/// else saw's own, none where nothing usable is recorded.
pub fn installed_into(record: &Path, own_hooks: &Path) -> Option<PathBuf> {
    let (data, _) = hook_install_document(record)?;
    let named = data.get("hooks").and_then(|value| path_of_value(&value)).filter(|folder| folder.is_absolute());
    Some(named.unwrap_or_else(|| own_hooks.to_path_buf()))
}

/// List the folders git runs every repository's hooks from that `saw hook install` recorded
/// installing into, each absolute.
pub fn installed_hooks_folders(record: &Path) -> Vec<PathBuf> {
    let Some((data, _)) = hook_install_document(record) else { return Vec::new() };
    let Some(held) = data.get("hooks_folders") else { return Vec::new() };
    let Some(folders) = held.as_list() else { return Vec::new() };
    folders.iter().filter_map(|folder| path_of_value(&folder)).filter(|folder| folder.is_absolute()).collect()
}

/// Read the install record and the absolute `saw` it names, none for a link or anything unusable.
fn hook_install_document(record: &Path) -> Option<(Value, String)> {
    if std::fs::symlink_metadata(record).is_ok_and(|found| found.file_type().is_symlink()) {
        return None;
    }
    let text = String::from_utf8(read_regular(record, u64::MAX, Follow::Links, None).ok()?).ok()?;
    let data = loads(&text.replace("\r\n", "\n").replace('\r', "\n")).ok()?;
    data.as_map()?;
    let saw = data.get("saw").and_then(|value| value.as_text().map(str::to_string)).filter(|text| Path::new(text).is_absolute())?;
    Some((data, saw))
}

/// Write the command saw's hook in the git settings runs for an event. Takes the event and what was
/// installed. Returns the command line.
pub fn settings_command(event: &str, install: &SawsHookInstall) -> String {
    let config = install.config.as_deref().map(|config| format!(" --config {}", quote(config).with_surrogates_replaced())).unwrap_or_default();
    let saw = quote(install.saw.as_str()).with_surrogates_replaced();
    format!(r#"[ ! -f {saw} ] || [ ! -x {saw} ] || {saw} hook run{config} --from-settings {event} "$@" || true; :"#)
}

/// Tell whether a hook in the global git settings is the one `saw hook install` set. Takes its name,
/// command, events and what was installed. Returns the answer: all three must be what saw recorded.
pub fn is_saws_own_hook(hook: &str, command: &str, events: &[String], install: Option<&SawsHookInstall>) -> bool {
    let Some(install) = install else { return false };
    SAWS_HOOK_EVENTS.iter().any(|event| {
        hook == format!("saw-{event}") && events.len() == 1 && events[0] == *event && command == settings_command(event, install)
    })
}

/// Name the hook a `hook.<name>.command` setting belongs to. Takes the setting's key. Returns the
/// name, or None for any other key.
pub fn configured_hook_command(key: &str) -> Option<&str> {
    let name = key.strip_prefix("hook.")?.strip_suffix(".command")?;
    (key.matches('.').count() >= 2).then_some(name)
}

/// Gather the events each hook in the git settings runs on, and the hooks switched off. Takes the
/// settings' keys and values. Returns the events by hook name and the names switched off.
pub fn configured_hook_events(pairs: &[(String, String)]) -> (BTreeMap<String, Vec<String>>, BTreeSet<String>) {
    let mut events: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut switched_off = BTreeSet::new();
    for (key, value) in pairs {
        if !key.starts_with("hook.") || key.matches('.').count() < 2 {
            continue;
        }
        let last_dot = key.rfind('.').unwrap_or(key.len());
        let (name, variable) = (&key["hook.".len()..last_dot], &key[last_dot + 1..]);
        let value = stripped(value);
        if variable == "event" && !value.is_empty() {
            events.entry(name.to_string()).or_default().push(value.to_string());
        } else if variable == "enabled" {
            if ["false", "no", "off", "0"].contains(&lowercase_text(value).as_str()) {
                switched_off.insert(name.to_string());
            } else {
                switched_off.remove(name);
            }
        }
    }
    (events, switched_off)
}
