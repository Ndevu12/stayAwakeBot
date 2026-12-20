//! Reads the entries one repository adds to a fingerprint: the program-running settings a repository
//! controls and the files their words name, the hooks in the folder git names, and the files around them.

use std::cell::Cell;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::super::exec_keys::rule_for;
use super::super::locate::Found;
use super::super::origins::{controlled_by_a_repository, is_operator_scope};
use super::super::paths;
use super::{files, hex, named_files, runs_a_program, saws_own_hook, Environment, HOOK, HOOKS_FOLDER, HOOK_LINK, SETTING};

const OWN_SCOPES: [&str; 2] = ["local", "worktree"];
const HOOKS_KEY: &str = "core.hookspath";
const NEVER_RUN_SUFFIX: &str = ".sample";
const WHOLE_PATH_PREFIXES: [&str; 3] = ["/", "~", "%(prefix)/"];

/// One repository's entries and the value of the `core.hooksPath` git applies, when one does.
pub(super) struct Read {
    pub entries: Vec<Vec<String>>,
    pub hooks_path: Option<String>,
}

/// One setting git lists: its scope, whether a repository controls it, its key and its value.
struct Listed {
    scope: String,
    repository_controlled: bool,
    key: String,
    value: String,
}

/// Read one repository's entries from git's listing of every setting with its scope and file, the
/// whole path of the hooks folder git names for it and where it lies, or say why a file is not read.
pub(super) fn read(listing: &[u8], hooks_folder: &Path, found: &Found, budget: &Cell<usize>, environ: &Environment) -> Result<Read, String> {
    let listed = settings(listing, &found.place);
    let base = found.top.clone().unwrap_or_else(|| found.place.clone());
    let mut entries: Vec<Vec<String>> = Vec::new();
    let mut hooks_setting: Option<&Listed> = None;
    for setting in &listed {
        if setting.key.to_lowercase() == HOOKS_KEY && !setting.value.is_empty() {
            hooks_setting = Some(setting);
        }
        let Some(rule) = rule_for(&setting.key).filter(|rule| runs_a_program(rule, &setting.key, &setting.value, environ)) else { continue };
        if setting.repository_controlled {
            entries.push(vec![SETTING.into(), setting.scope.clone(), setting.key.clone(), setting.value.clone()]);
            entries.extend(named_files::read(rule, &setting.key, &setting.value, &base, budget, environ)?);
        }
    }
    let operators_own = hooks_setting.is_some_and(|setting| !setting.repository_controlled && names_a_whole_path(&setting.value));
    let folder: Option<PathBuf> = (!operators_own).then(|| folder_of_the_hooks(hooks_setting, hooks_folder, found));
    if let Some(folder) = &folder {
        let hooks = hook_files(folder, budget, environ)?;
        if !hooks.is_empty() {
            entries.push(vec![HOOKS_FOLDER.into(), paths::real_path(folder).display().to_string()]);
            entries.extend(hooks);
        }
    }
    if let Some(top) = &found.top {
        let named = folder.as_deref().filter(|_| hooks_setting.is_some());
        entries.extend(files::tree_holding_the_hooks(named, top, &found.common_dir, budget)?);
        entries.extend(files::manager_files(top, budget)?);
    }
    Ok(Read { entries, hooks_path: hooks_setting.map(|setting| setting.value.clone()) })
}

/// Give the hooks folder git names, or for a command run outside its working tree the folder a relative
/// `core.hooksPath` names from the top of that tree, where git runs the hooks of a command it enters.
fn folder_of_the_hooks(setting: Option<&Listed>, named_by_git: &Path, found: &Found) -> PathBuf {
    match (setting, &found.top) {
        (Some(setting), Some(top)) if !found.inside_the_work_tree && !names_a_whole_path(&setting.value) => paths::normalize(&top.join(&setting.value)),
        _ => named_by_git.to_path_buf(),
    }
}

/// Read the whole path git printed for the hooks folder, or say why saw cannot read it exactly.
pub(super) fn hooks_folder_named(printed: Option<&[u8]>) -> Result<PathBuf, String> {
    const UNREAD: &str = "git did not name the hooks folder in a way saw can read";
    let printed = printed.ok_or(UNREAD)?;
    let line = printed.strip_suffix(b"\n").map(|line| line.strip_suffix(b"\r").unwrap_or(line)).ok_or(UNREAD)?;
    let text = std::str::from_utf8(line).map_err(|_| UNREAD)?;
    let path = PathBuf::from(text);
    if text.is_empty() || text.contains(['\n', '\r']) || !path.is_absolute() {
        return Err(UNREAD.to_string());
    }
    Ok(path)
}

/// Split git's listing into settings, each marked when a repository controls it: the repository's own
/// scopes, and the operator's scopes read from a file inside a repository.
fn settings(listing: &[u8], place: &Path) -> Vec<Listed> {
    let listed = String::from_utf8_lossy(listing);
    let fields: Vec<&str> = listed.split('\0').collect();
    let mut found = Vec::new();
    for triple in fields.chunks_exact(3) {
        let (scope, origin, entry) = (triple[0], triple[1], triple[2]);
        let Some((key, value)) = entry.split_once('\n') else { continue };
        let repository_controlled = OWN_SCOPES.contains(&scope) || (is_operator_scope(scope) && controlled_by_a_repository(scope, origin, place));
        found.push(Listed { scope: scope.into(), repository_controlled, key: key.into(), value: value.into() });
    }
    found
}

/// Tell whether a `core.hooksPath` value names a folder by its whole path once git expands it.
fn names_a_whole_path(value: &str) -> bool {
    Path::new(value).is_absolute() || WHOLE_PATH_PREFIXES.iter().any(|prefix| value.starts_with(prefix))
}

/// List every file under the hooks folder git runs hooks from with the sha256 of its contents or a link's
/// target, but git's examples and saw's own hooks. A folder that is not there or not read is an error.
fn hook_files(folder: &Path, budget: &Cell<usize>, environ: &Environment) -> Result<Vec<Vec<String>>, String> {
    match fs::metadata(folder) {
        Ok(found) if found.is_dir() => {}
        Ok(_) => return Err(format!("the hooks folder {} is not a folder", folder.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(format!("the hooks folder {} is not there", folder.display())),
        Err(error) => return Err(format!("the hooks folder {} could not be read: {error}", folder.display())),
    }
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
