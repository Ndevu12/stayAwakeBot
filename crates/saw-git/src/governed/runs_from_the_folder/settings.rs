//! Finds the settings that make git run a file or folder in a working tree: a hooks folder or
//! template, a command naming a file there in any of its words, or an included configuration file.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::paths::real_path;

use super::places::{Places, candidates, expanded, in_the_tree, words};
use crate::calls::{CONFIG_LIST_WITH_SCOPES, REV_PARSE_ABSOLUTE_GIT_DIR, REV_PARSE_TOP_LEVEL};
use crate::exec_surface::{Runs, rule_for};
use crate::governed::{output_of, text_of};
use crate::{Git, Request};
use saw_platform::files::presence::anything_at;

const FOLDER_KEYS: [&str; 1] = ["init.templatedir"];
const INCLUDES: [&str; 1] = ["include.path"];

/// One setting with the folder its relative paths start from.
pub type PlacedSetting = (String, Option<String>, PathBuf);

/// Find the top of a repository's working tree, None when it has none.
pub fn top_of(git: &Git, repo: &Path) -> Option<PathBuf> {
    let top = text_of(git, &Request::new(Some(repo), REV_PARSE_TOP_LEVEL.call()));
    (!top.is_empty()).then(|| PathBuf::from(top))
}

/// Find a repository's git directory, None when git does not say.
pub fn git_dir_of(git: &Git, repo: &Path) -> Option<PathBuf> {
    let found = text_of(git, &Request::new(Some(repo), REV_PARSE_ABSOLUTE_GIT_DIR.call()));
    (!found.is_empty()).then(|| PathBuf::from(found))
}

/// Pick the settings that make git run a file or folder in a working tree, the command's own or
/// any other, each written `key=value`. Relative paths start from `beside`, else the top or `place`.
pub fn settings_running_working_tree_files(git: &Git, place: &Path, top: Option<&Path>, settings: &[(String, Option<String>)], beside: Option<&Path>) -> Vec<String> {
    let base = top.unwrap_or(place).to_path_buf();
    let git_dir = git_dir_of(git, &base).unwrap_or_else(|| base.join(".git"));
    let placed: Vec<PlacedSetting> = settings.iter().map(|(key, value)| (key.clone(), value.clone(), beside.unwrap_or(&base).to_path_buf())).collect();
    let mut picked: Vec<String> = Vec::new();
    for (text, path, named_program) in named_paths(git, &base, &git_dir, &placed) {
        if (named_program || anything_at(&path)) && lies_in_any_working_tree(git, &path, top, place) && !picked.contains(&text) {
            picked.push(text);
        }
    }
    picked
}

/// Tell whether a setting includes another settings file.
pub(super) fn includes(key: &str) -> bool {
    let lowered = key.to_lowercase();
    INCLUDES.contains(&lowered.as_str()) || (lowered.starts_with("includeif.") && lowered.ends_with(".path"))
}

/// Find the settings that name a file or folder for git to run, copy hooks from or include, each as
/// `key=value`, the path, and whether the path is the setting's own program or folder.
pub fn named_paths(git: &Git, top: &Path, git_dir: &Path, settings: &[PlacedSetting]) -> Vec<(String, PathBuf, bool)> {
    let mut named = Vec::new();
    for (key, value, beside) in settings {
        let Some(value) = value else { continue };
        let lowered = key.to_lowercase();
        let places = Places { git, top: top.to_path_buf(), git_dir: git_dir.to_path_buf(), beside: beside.clone() };
        let from_top = places.beside(top);
        let mut paths: Vec<(PathBuf, bool)> = Vec::new();
        if includes(key) {
            paths.extend(candidates(&words(value, &places), &places).into_iter().map(|path| (path, true)));
        } else if FOLDER_KEYS.contains(&lowered.as_str()) {
            paths.extend(candidates(&words(value, &places), &from_top).into_iter().map(|path| (path, true)));
        } else {
            let Some(rule) = rule_for(key) else { continue };
            if rule.runs == Runs::HooksDirectory {
                paths.extend(candidates(&words(value, &places), &from_top).into_iter().map(|path| (path, true)));
            } else {
                let home = expanded(git, "~");
                let command = rule.command(key, Some(value), Some(&home));
                let said = command.map(|command| words(&command, &from_top)).unwrap_or_default();
                let program: Vec<String> = said.first().filter(|first| first.contains('/')).cloned().into_iter().collect();
                paths.extend(candidates(&program, &from_top).into_iter().map(|path| (path, true)));
                paths.extend(candidates(said.get(1..).unwrap_or_default(), &from_top).into_iter().map(|path| (path, false)));
            }
        }
        named.extend(paths.into_iter().map(|(path, own)| (format!("{key}={value}"), path, own)));
    }
    named
}

/// List the folder's own configuration, local, global or included, None when git could not.
pub(super) fn listed_settings(git: &Git, repo: &Path) -> Option<Vec<PlacedSetting>> {
    let top = top_of(git, repo)?;
    let listed = output_of(git, &Request::new(Some(repo), CONFIG_LIST_WITH_SCOPES.call()))?;
    let fields: Vec<&[u8]> = listed.split(|byte| *byte == 0).collect();
    let mut settings: Vec<PlacedSetting> = Vec::new();
    for triple in fields.chunks_exact(3) {
        let origin = String::from_utf8_lossy(triple[1]);
        let entry = String::from_utf8_lossy(triple[2]);
        let (key, value) = entry.split_once('\n').unwrap_or((&entry, ""));
        let place = origin.strip_prefix("file:").unwrap_or(&origin);
        let beside = if !place.is_empty() && !place.starts_with("command line:") && !place.starts_with("blob:") {
            repo.join(place).parent().map_or_else(|| top.clone(), Path::to_path_buf)
        } else {
            top.clone()
        };
        settings.push((key.to_string(), Some(value.to_string()), beside));
    }
    Some(settings)
}

/// List the files and folders in the working tree that the folder's own configuration has git run
/// or include, None when git could not list it.
pub fn configured_paths(git: &Git, repo: &Path) -> Option<BTreeSet<String>> {
    let (top, settings) = (top_of(git, repo)?, listed_settings(git, repo)?);
    let git_dir = git_dir_of(git, repo).unwrap_or_else(|| top.join(".git"));
    Some(named_paths(git, &top, &git_dir, &settings).iter().filter_map(|(_, path, _)| in_the_tree(&top, path)).collect())
}

/// Tell whether a path lies in the command's own working tree or in any other, outside its git directory.
pub fn lies_in_any_working_tree(git: &Git, path: &Path, top: Option<&Path>, place: &Path) -> bool {
    top.is_some_and(|top| in_the_tree(top, path).is_some())
        || match path.to_str() {
            Some(written) => lies_in_a_working_tree(git, written, place),
            None => path_lies_in_a_working_tree(git, &place.join(path)),
        }
}

/// Tell whether a folder is inside some git working tree, also through a repository with no
/// working tree that lies among its files.
pub fn lies_in_a_working_tree(git: &Git, folder: &str, place: &Path) -> bool {
    let named = expanded(git, folder);
    path_lies_in_a_working_tree(git, &if named.is_absolute() { named } else { place.join(named) })
}

/// Tell whether a path, read byte for byte from the nearest folder of it that exists, is inside
/// some git working tree, also through a repository with no working tree among its files.
pub fn path_lies_in_a_working_tree(git: &Git, path: &Path) -> bool {
    let path = path.to_path_buf();
    let mut probe = if path.is_dir() { path.clone() } else { path.parent().map_or_else(|| path.clone(), Path::to_path_buf) };
    while !probe.is_dir() && let Some(above) = probe.parent().map(Path::to_path_buf) {
        if above == probe {
            break;
        }
        probe = above;
    }
    let mut probe = real_path(&probe);
    loop {
        if top_of(git, &probe).is_some() {
            return true;
        }
        let Some(found) = git_dir_of(git, &probe) else { return false };
        let above = real_path(&found).parent().map(Path::to_path_buf);
        let Some(above) = above.filter(|above| found.file_name().is_none_or(|name| name != ".git") && probe.starts_with(above) && *above != probe) else {
            return false;
        };
        probe = above;
    }
}
