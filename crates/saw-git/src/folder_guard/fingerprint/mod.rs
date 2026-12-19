//! The fingerprint of the programs a repository's own git settings start: its own program-running
//! settings, its own hooks but saw's, and the files around them. Nothing in the folder is run.

mod files;
mod hooks_run_from;

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};

use saw_utils::json::writing::{to_string, Style};
use sha2::{Digest, Sha256};

use super::exec_keys::{rule_for, subsection, ExecKey, Runs};
use super::locate::Found;
use super::paths;
use super::Environment;
use crate::command_typing::tables::table;

const OWN_SCOPES: [&str; 2] = ["local", "worktree"];
const HOOKS_KEY: &str = "core.hookspath";
const BOOLEAN_WORDS: [&str; 9] = ["true", "false", "yes", "no", "on", "off", "1", "0", ""];
const EXT_PREFIX: &str = "ext::";
const SETTING: &str = "setting";
const HOOKS_FOLDER: &str = "hooks";
const HOOK: &str = "hook";
const HOOK_LINK: &str = "hook-link";
const RUN: [&str; 3] = [SETTING, HOOK, HOOK_LINK];
const NEVER_RUN_SUFFIX: &str = ".sample";
const COMPACT_KEEPING_NON_ASCII: Style = Style { indent: None, compact_separators: true, ensure_ascii: false };

/// The programs one repository's own settings start, as sorted entries: `["setting", scope, key,
/// value]`, `["hooks", folder]`, `["hook", name, sha256]` and the files around them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// The repository's common git directory, every link resolved: the key it is kept under.
    pub repository: PathBuf,
    /// The folder to name it by: the top of its working tree, or its git directory without one.
    pub folder: PathBuf,
    pub entries: Vec<Vec<String>>,
    /// Whether git, for this command, runs the hooks of the folder the entries cover: always but for
    /// a relative hooks folder git resolves against another folder.
    pub covers_the_hooks_git_runs: bool,
}

impl Fingerprint {
    /// Tell whether the repository's own settings start no program at all: no setting and no hook.
    pub fn is_empty(&self) -> bool {
        !self.entries.iter().any(|entry| entry.first().is_some_and(|tag| RUN.contains(&tag.as_str())))
    }

    /// Give the sha256, in hex, of the entries written as compact JSON.
    pub fn digest(&self) -> String {
        hex(&Sha256::digest(to_string(&self.entries, COMPACT_KEEPING_NON_ASCII).unwrap_or_default().as_bytes()))
    }

    /// Name what the settings start, in order, in a person's words: each setting's key and each hook
    /// by name.
    pub fn named(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for entry in &self.entries {
            let name = match entry.first().map(String::as_str) {
                Some(SETTING) => entry.get(2).cloned(),
                Some(HOOK) => entry.get(1).map(|name| format!("the {name} hook")),
                _ => None,
            };
            if let Some(name) = name.filter(|name| !names.contains(name)) {
                names.push(name);
            }
        }
        names
    }

    /// Name the hooks folder whose files are in the fingerprint, none without one.
    pub fn hooks_folder(&self) -> Option<&str> {
        self.entries.iter().find(|entry| entry.first().is_some_and(|tag| tag == HOOKS_FOLDER)).and_then(|entry| entry.get(1)).map(String::as_str)
    }
}

/// Read the fingerprint from git's listing of every setting with its scope and where the
/// repository lies, or say why a file around the hooks could not be read.
pub fn from_listing(listing: &[u8], found: &Found, environ: &Environment) -> Result<Fingerprint, String> {
    let listed = String::from_utf8_lossy(listing);
    let fields: Vec<&str> = listed.split('\0').collect();
    let mut entries: Vec<Vec<String>> = Vec::new();
    let mut hooks_setting: Option<(String, String)> = None;
    for pair in fields.chunks_exact(2) {
        let (scope, entry) = (pair[0], pair[1]);
        let Some((key, value)) = entry.split_once('\n') else { continue };
        if key.to_lowercase() == HOOKS_KEY && !value.is_empty() {
            hooks_setting = Some((scope.to_string(), value.to_string()));
        }
        let runs = rule_for(key).is_some_and(|rule| runs_a_program(rule, key, value, environ));
        if OWN_SCOPES.contains(&scope) && runs {
            entries.push(vec![SETTING.into(), scope.into(), key.into(), value.into()]);
        }
    }
    let named_by_a_setting = hooks_setting.is_some();
    let covers_the_hooks_git_runs = hooks_run_from::covers_the_hooks_git_runs(hooks_setting.as_ref().map(|(_, value)| value.as_str()), found, environ);
    let folder = own_hooks_folder(hooks_setting, found, environ);
    let budget = Cell::new(0);
    if let Some(folder) = &folder {
        let hooks = hook_files(folder, &budget, environ)?;
        if !hooks.is_empty() {
            entries.push(vec![HOOKS_FOLDER.into(), paths::real_path(folder).display().to_string()]);
            entries.extend(hooks);
        }
    }
    if let Some(top) = &found.top {
        let named = folder.as_deref().filter(|_| named_by_a_setting);
        entries.extend(files::tree_holding_the_hooks(named, top, &found.common_dir, &budget)?);
        entries.extend(files::manager_files(top, &budget)?);
    }
    entries.sort();
    entries.dedup();
    let folder = found.top.clone().unwrap_or_else(|| found.git_dir.clone());
    Ok(Fingerprint { repository: paths::real_path(&found.common_dir), folder, entries, covers_the_hooks_git_runs })
}

/// Tell whether a setting's value starts a program, by its rule and key.
pub(super) fn runs_a_program(rule: &ExecKey, key: &str, value: &str, environ: &Environment) -> bool {
    let text = value.trim();
    let lowered = text.to_lowercase();
    match rule.runs {
        Runs::HooksDirectory => !text.is_empty(),
        Runs::EnablesTransport => !text.is_empty() && lowered != "never",
        Runs::UnlessBoolean => !BOOLEAN_WORDS.contains(&lowered.as_str()),
        Runs::AfterBang => text.starts_with('!'),
        Runs::ExtTransport => subsection(key).is_some_and(|sub| sub.to_lowercase().starts_with(EXT_PREFIX)),
        Runs::ExtAddress => lowered.starts_with(EXT_PREFIX),
        Runs::AbsolutePath => !text.is_empty() && Path::new(&paths::expand_user(text, environ)).is_absolute(),
        Runs::Command => !text.is_empty(),
    }
}

/// Find the repository's own hooks folder git runs hooks from: the one its settings name, a relative
/// one the operator's settings name, or the default. None while the operator's own folder is in force.
fn own_hooks_folder(setting: Option<(String, String)>, found: &Found, environ: &Environment) -> Option<PathBuf> {
    let Some((scope, value)) = setting else { return Some(found.common_dir.join("hooks")) };
    let expanded = PathBuf::from(paths::expand_user(&value, environ));
    if expanded.is_absolute() {
        return OWN_SCOPES.contains(&scope.as_str()).then_some(expanded);
    }
    let base = found.top.clone().unwrap_or_else(|| found.git_dir.clone());
    Some(paths::normalize(&base.join(expanded)))
}

/// List every file under a hooks folder, each path with the sha256 of its contents or a link's
/// target, but the example files git writes and the hooks saw installs.
fn hook_files(folder: &Path, budget: &Cell<usize>, environ: &Environment) -> Result<Vec<Vec<String>>, String> {
    let mut found = Vec::new();
    for (rel, link, value) in files::walk(folder, budget)? {
        if !rel.contains('/') && rel.ends_with(NEVER_RUN_SUFFIX) {
            continue;
        }
        if !link && saws_own_hook(Path::new(&rel), environ).is_some_and(|own| hex(&Sha256::digest(&own)) == value) {
            continue;
        }
        found.push(vec![if link { HOOK_LINK } else { HOOK }.into(), rel, value]);
    }
    Ok(found)
}

/// Read the bytes of the hook saw installs at a path in its own template, none without one.
pub(super) fn saws_own_hook(rel: &Path, environ: &Environment) -> Option<Vec<u8>> {
    let config = match environ.get("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
        Some(config) => PathBuf::from(config),
        None => PathBuf::from(paths::home_folder(environ)?).join(".config"),
    };
    let folder = table("saws_own_hooks_folder").iter().fold(config, |path, part| path.join(part));
    let path = folder.join(rel);
    fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()).then(|| fs::read(&path).ok()).flatten()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
