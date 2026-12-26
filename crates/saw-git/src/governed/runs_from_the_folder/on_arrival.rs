//! Picks the changed paths that git or a hook manager runs, or reads to decide what runs, on its
//! own once an update lands.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_platform::shell_pattern;
use saw_utils::characters::casefold;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{Style, to_string};

use super::hooks::{hook_files, hooks_folder, hooks_in};
use super::landing::Landing;
use super::places::{LARGEST_CONFIG, Places, normalised, relative, resolved, text_of, words};
use super::settings::{configured_paths, git_dir_of, top_of};
use crate::calls::LS_FILES;
use crate::governed::output_of;
use crate::hook_managers::hook_managers;
use crate::{Git, Request};

const NPM_SCRIPT_COMMANDS: [&str; 5] = ["test", "t", "start", "stop", "restart"];
const RUNNERS: [&str; 4] = ["npm", "yarn", "pnpm", "bun"];
const RUN_WORDS: [&str; 4] = ["run", "run-script", "rum", "urn"];
const SCRIPT_LISTS: [&str; 2] = ["pre-commit", "precommit"];
const MAKEFILE_NAMES: [&str; 3] = ["Makefile", "makefile", "GNUmakefile"];
const PACKAGE: &str = "package.json";

/// Reads a path's bytes, None for no file.
pub type Reader<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

/// Pick the changed paths that git or a hook manager runs, or reads to decide what runs, from each
/// path's bytes before and after. None when git cannot say where hooks run from or what it tracks.
pub fn run_on_arrival(git: &Git, repo: &Path, landing: &Landing, changed: &[String], before: Reader<'_>, after: Reader<'_>) -> Option<Vec<String>> {
    let (folder, top, git_dir) = (hooks_folder(git, repo)?, top_of(git, repo)?, git_dir_of(git, repo)?);
    let picked = hook_files(git, repo, landing)?;
    let tracked = tracked(git, repo)?;
    let configured = configured_paths(git, repo)?;
    let managers = hook_managers();
    let moved: BTreeSet<&String> = changed.iter().collect();
    let known: BTreeSet<String> = tracked.into_iter().chain(changed.iter().cloned()).collect();
    let current = |rel: &str| if moved.contains(&rel.to_string()) { after(rel) } else { before(rel) };
    let manager_files: BTreeSet<String> = known.iter().filter(|rel| managers.files.iter().any(|pattern| shell_pattern::matches(&casefold(rel), &casefold(pattern)))).cloned().collect();
    let places = Places { git, top: top.clone(), git_dir, beside: top.clone() };
    let (named, scripts) = named_by_hooks(&places, &folder, &manager_files, &known, &current, &managers.package_keys);
    let mut found = picked;
    found.extend(changed.iter().filter(|rel| manager_files.contains(*rel) || named.contains(*rel) || under(rel, &configured)).cloned());
    if moved.contains(&PACKAGE.to_string()) {
        let (old, new) = (before(PACKAGE), after(PACKAGE));
        if package_keys_differ(old.as_deref(), new.as_deref(), &managers.package_keys) || scripts_differ(old.as_deref(), new.as_deref(), &scripts) {
            found.push(PACKAGE.to_string());
        }
    }
    let mut unique = Vec::new();
    for rel in found {
        if !unique.contains(&rel) {
            unique.push(rel);
        }
    }
    Some(unique)
}

/// Collect what the hooks and hook manager files run directly: the files they name, a Makefile they
/// run, the package.json scripts they run and the files those scripts name.
fn named_by_hooks(places: &Places<'_>, folder: &Path, manager_files: &BTreeSet<String>, known: &BTreeSet<String>, current: &dyn Fn(&str) -> Option<Vec<u8>>, package_keys: &[String]) -> (BTreeSet<String>, BTreeSet<String>) {
    let top = &places.top;
    let mut texts: Vec<(String, PathBuf)> = Vec::new();
    for hook in hooks_in(folder) {
        let data = match relative(top, &hook).filter(|rel| rel != ".") {
            Some(rel) => current(&rel),
            None => crate::attributes::regular_file(&hook, LARGEST_CONFIG as u64),
        };
        if let Some(data) = data.filter(|data| !data.is_empty()) {
            texts.push((text_of(&data), hook.parent().map_or_else(|| top.clone(), Path::to_path_buf)));
        }
    }
    for rel in manager_files {
        if let Some(data) = current(rel).filter(|data| !data.is_empty()) {
            texts.push((text_of(&data), top.join(rel).parent().map_or_else(|| top.clone(), Path::to_path_buf)));
        }
    }
    let package = package(current(PACKAGE).as_deref());
    let mut scripts: BTreeSet<String> = BTreeSet::new();
    for key in package_keys {
        let value = package.as_ref().and_then(|package| package.get(key));
        match value {
            Some(Value::List(names)) if SCRIPT_LISTS.contains(&key.as_str()) => {
                scripts.extend(names.iter().filter_map(|name| name.as_text().map(|name| name.trim().to_string())).filter(|name| !name.is_empty()));
            }
            Some(Value::Text(names)) if SCRIPT_LISTS.contains(&key.as_str()) => {
                scripts.extend(names.split(',').map(|name| name.trim().to_string()).filter(|name| !name.is_empty()));
            }
            Some(Value::Null) | None => {}
            Some(value) => texts.push((to_string(&value, Style::LINE).unwrap_or_default(), top.clone())),
        }
    }
    let mut named: BTreeSet<String> = BTreeSet::new();
    for (text, beside) in &texts {
        let here = places.beside(beside);
        let said = words(text, &here);
        named.extend(resolved(&said, &here).into_iter().filter(|rel| known.contains(rel)));
        named.extend(makefiles(&said).into_iter().filter(|rel| known.contains(rel)));
        scripts.extend(scripts_run(&said));
    }
    let entries = package.as_ref().and_then(|package| package.get("scripts")).filter(|entries| entries.as_map().is_some());
    for name in &scripts {
        if let Some(entry) = entries.as_ref().and_then(|entries| entries.get(name)).and_then(|entry| entry.as_text().map(String::from)) {
            named.extend(resolved(&words(&entry, places), places).into_iter().filter(|rel| known.contains(rel)));
        }
    }
    (named, scripts)
}

/// Find the package.json scripts a command runs through npm, yarn, pnpm or bun.
fn scripts_run(words: &[String]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (index, word) in words.iter().enumerate() {
        let following = &words[(index + 1).min(words.len())..(index + 3).min(words.len())];
        let Some(first) = following.first() else { continue };
        if word == "npm" && NPM_SCRIPT_COMMANDS.contains(&first.as_str()) {
            found.insert(if first == "t" { "test".to_string() } else { first.clone() });
        } else if RUNNERS.contains(&word.as_str()) && RUN_WORDS.contains(&first.as_str()) && following.len() > 1 {
            found.insert(following[1].clone());
        } else if (word == "yarn" || word == "pnpm") && !first.starts_with('-') && !RUN_WORDS.contains(&first.as_str()) {
            found.insert(first.clone());
        }
    }
    found
}

/// Name the Makefiles a command's `make` reads, from the top.
fn makefiles(words: &[String]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (index, word) in words.iter().enumerate() {
        if word != "make" && word != "gmake" {
            continue;
        }
        let following = &words[(index + 1).min(words.len())..(index + 3).min(words.len())];
        let folder = match following {
            [option, folder, ..] if option == "-C" || option == "--directory" => folder.as_str(),
            _ => ".",
        };
        found.extend(MAKEFILE_NAMES.iter().map(|name| normalised(&Path::new(folder).join(name)).to_string_lossy().into_owned()));
    }
    found
}

/// Tell whether a path is one of the folders or inside one.
fn under(rel: &str, folders: &BTreeSet<String>) -> bool {
    folders.iter().any(|folder| folder == "." || rel == folder || rel.starts_with(&format!("{}/", folder.trim_end_matches('/'))))
}

/// List the paths the folder tracks, None when git could not.
fn tracked(git: &Git, repo: &Path) -> Option<Vec<String>> {
    let listed = output_of(git, &Request::new(Some(repo), LS_FILES.call()))?;
    Some(listed.split(|byte| *byte == 0).filter(|path| !path.is_empty()).map(|path| String::from_utf8_lossy(path).into_owned()).collect())
}

/// Read package.json's object, None when it cannot be read as one.
fn package(data: Option<&[u8]>) -> Option<Value> {
    let data = data.filter(|data| !data.is_empty())?;
    let text = std::str::from_utf8(&data[..data.len().min(LARGEST_CONFIG)]).ok()?;
    let loaded = loads(text.strip_prefix('\u{feff}').unwrap_or(text)).ok()?;
    loaded.as_map().is_some().then_some(loaded)
}

/// Tell whether any of the named scripts differs between two versions of package.json.
fn scripts_differ(before: Option<&[u8]>, after: Option<&[u8]>, scripts: &BTreeSet<String>) -> bool {
    let entries = |data: Option<&[u8]>| package(data).and_then(|package| package.get("scripts")).filter(|found| found.as_map().is_some());
    let (old, new) = (entries(before), entries(after));
    scripts.iter().any(|name| old.as_ref().and_then(|old| old.get(name)) != new.as_ref().and_then(|new| new.get(name)))
}

/// Tell whether package.json's hook manager keys differ between two versions, true for a version
/// that cannot be read.
fn package_keys_differ(before: Option<&[u8]>, after: Option<&[u8]>, keys: &[String]) -> bool {
    let read = |data: Option<&[u8]>| -> Option<Option<Value>> {
        let Some(data) = data else { return Some(None) };
        let text = std::str::from_utf8(&data[..data.len().min(LARGEST_CONFIG)]).ok()?;
        let loaded = loads(text.strip_prefix('\u{feff}').unwrap_or(text)).ok()?;
        Some(loaded.as_map().is_some().then_some(loaded))
    };
    let (Some(old), Some(new)) = (read(before), read(after)) else { return true };
    keys.iter().any(|key| old.as_ref().and_then(|old| old.get(key)) != new.as_ref().and_then(|new| new.get(key)))
}
