//! Collects the git settings that can set up a credential helper, from the three places git takes
//! them: the operator's own settings, the environment, and a repository's own settings files.

use std::path::{Path, PathBuf};

use saw_git::environment_settings::environment_settings;
use saw_git::operator_settings::{file_settings_with_origin, file_turns_on, settings_with_origin, SettingEntry};
use saw_git::git_dir_pointers::{common_dir, gitfile_target, is_git_directory};
use saw_git::operator_scopes::there_but_unreadable;
use saw_git::settled_paths::settled_path;
use saw_platform::account::home_of_user;
use saw_platform::files::presence::{exists, is_folder, is_regular_file};

use super::CredentialHost;

/// The operator's settings that set up a helper or bring in another settings file.
pub const HELPER_SETTINGS: &str = r"^(credential\.(.*\.)?helper|include(if\..+)?\.path)$";

/// A repository's own settings that set up a helper or bring in another settings file.
pub const REPOSITORY_HELPER_SETTINGS: &str = r"^(credential\.(.*\.)?helper|include(if\..+)?\.path)$";

/// The variables that point the operator's git at a repository or settings file of their own.
pub const GIT_LOCATION_VARIABLES: &[&str] = &["GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY", "GIT_CONFIG"];

/// The variables outside git's own `GIT_` names that change which settings files git reads: the
/// home it reads them under, and on Windows the variables git for Windows takes a home from.
pub const SETTINGS_HOME_VARIABLES: &[&str] = &["HOME", "XDG_CONFIG_HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH"];

/// Where git says an environment setting was set.
const COMMAND_LINE: &str = "command line:";

/// Tell whether a path is a regular file, failing closed: a path whose kind cannot be told is not
/// called absent. Takes the path. Returns the answer, or none when it could not be told.
pub fn is_file(path: &Path) -> Option<bool> {
    is_regular_file(path).ok()
}

fn names_helper_or_include(key: &[u8]) -> bool {
    (key.starts_with(b"credential.") && key.ends_with(b".helper"))
        || key == b"include.path"
        || (key.starts_with(b"includeif.") && key.ends_with(b".path"))
}

/// List the helper and include settings git takes from the environment, in git's order and in
/// git's reading: those of `GIT_CONFIG_COUNT`, then those of `GIT_CONFIG_PARAMETERS`. Takes what the
/// check looks at. Returns them, or none for settings git refuses or text saw cannot hold.
pub fn environment_entries(host: &CredentialHost) -> Option<Vec<SettingEntry>> {
    let mut entries = Vec::new();
    for setting in environment_settings(host.env.os_variables()).ok()? {
        if !names_helper_or_include(&setting.key) {
            continue;
        }
        let key = std::str::from_utf8(&setting.key).ok()?;
        let value = setting.value.as_deref().map(std::str::from_utf8).transpose().ok()?;
        entries.push(SettingEntry::from_text(COMMAND_LINE, key, value));
    }
    Some(entries)
}

/// Tell whether the environment the check reads points git at a repository or settings file of
/// its own, through a non-empty `GIT_DIR`, `GIT_COMMON_DIR`, `GIT_WORK_TREE`,
/// `GIT_OBJECT_DIRECTORY` or `GIT_CONFIG`, whatever bytes it holds. Takes what the check looks at.
/// Returns the answer.
pub fn names_git_locations(host: &CredentialHost) -> bool {
    GIT_LOCATION_VARIABLES.iter().any(|name| host.env.os_value(name).is_some_and(|value| !value.is_empty()))
}

/// Tell whether the environment was given a variable that changes git's settings more than once:
/// any `GIT_` variable, or one that names the home git reads settings under. Takes what the check
/// looks at. Returns the answer.
pub fn repeats_settings_variables(host: &CredentialHost) -> bool {
    host.env.repeated_names().iter().any(|name| {
        let name = name.as_encoded_bytes();
        name.starts_with(b"GIT_") || SETTINGS_HOME_VARIABLES.iter().any(|home| name == home.as_bytes())
    })
}

/// Tell whether a regular settings file is at a path. Takes the path. Returns the answer, or none
/// when something else is there or that could not be told.
fn settings_file_present(path: &Path) -> Option<bool> {
    if !exists(path).ok()? {
        return Some(false);
    }
    is_file(path)?.then_some(true)
}

/// Keep a path that settles into one path every process opens. Takes the path. Returns it
/// unchanged, or none when it does not settle.
fn settling(path: PathBuf) -> Option<PathBuf> {
    settled_path(&path).map(|_| path)
}

/// List the settings files git reads for a repository itself: its shared `config` and, when that
/// turns on `extensions.worktreeConfig`, its worktree's `config.worktree`, each named the way main
/// names it. The git directory and its common directory are read the way git's setup reads them.
/// Takes what the check looks at and the repository. Returns them, or none for a git directory git
/// would not take, a path that does not settle into one every process opens, or a settings file
/// that is there but is not a regular file.
pub fn repository_config_files(host: &CredentialHost, repo: &Path) -> Option<Vec<PathBuf>> {
    let dot_git = settling(repo.join(".git"))?;
    let git_dir = if is_folder(&dot_git).ok()? {
        dot_git
    } else if !is_file(&dot_git)? {
        return None;
    } else {
        settling(gitfile_target(&dot_git)?)?
    };
    if !is_git_directory(&git_dir) {
        return None;
    }
    let common = settling(common_dir(&git_dir)?)?;
    let shared = settling(common.join("config"))?;
    if !settings_file_present(&shared)? {
        return Some(Vec::new());
    }
    let worktree = settling(git_dir.join("config.worktree"))?;
    let worktree_present = settings_file_present(&worktree);
    if worktree_present == Some(false) {
        return Some(vec![shared]);
    }
    if !file_turns_on(host.git, &shared, "extensions.worktreeConfig")? {
        return Some(vec![shared]);
    }
    worktree_present.map(|_| vec![shared, worktree])
}

/// List the helper and include settings a repository's own settings files hold, in git's order.
/// Takes what the check looks at and the repository. Returns them, or none when one of the files
/// could not be read.
pub fn repository_entries(host: &CredentialHost, repo: &Path) -> Option<Vec<SettingEntry>> {
    let mut entries = Vec::new();
    for path in repository_config_files(host, repo)? {
        entries.extend(file_settings_with_origin(host.git, &path, &["--get-regexp", REPOSITORY_HELPER_SETTINGS])?);
    }
    Some(entries)
}

/// List the operator's own helper and include settings, outside any repository. An include whose
/// target settles into one readable file every process opens is left out: git's read took its
/// settings in already. Takes what the check looks at. Returns them, or none when git could not
/// read them.
pub fn operator_entries(host: &CredentialHost) -> Option<Vec<SettingEntry>> {
    let entries = settings_with_origin(host.git, &["--get-regexp", HELPER_SETTINGS])?;
    Some(entries.into_iter().filter(|entry| !(entry.key == "include.path" && include_read_alike(host, entry))).collect())
}

/// Tell whether every process reads the same file for an include: its key and path are git's own
/// bytes, its target settles without a per-process path, and is either absent for every process or a
/// readable regular file. Takes what the check looks at and the include. Returns the answer.
fn include_read_alike(host: &CredentialHost, include: &SettingEntry) -> bool {
    let Some(value) = include.value.as_deref().filter(|value| include.exact && !value.is_empty()) else { return false };
    let Some(settled) = include_target(host, include.file.as_deref(), value).and_then(|target| settled_path(&target)) else { return false };
    exists(&settled).is_ok() && !there_but_unreadable(&settled)
}

/// Name the file an include brings in, the way git names it: `~/` under `HOME`, `~user/` under
/// that user's home, and a relative path under the folder of the file that includes it. Takes what
/// the check looks at, the settings file the include was set in, and its value. Returns the file,
/// or none when it cannot be named.
fn include_target(host: &CredentialHost, file: Option<&Path>, value: &str) -> Option<PathBuf> {
    if value.starts_with("%(") {
        return None;
    }
    let named = match value.strip_prefix('~') {
        Some(rest) => {
            let (user, rest) = rest.split_once('/').unwrap_or((rest, ""));
            let home = if user.is_empty() {
                PathBuf::from(host.env.os_value("HOME").filter(|home| !home.is_empty())?)
            } else {
                home_of_user(user)?
            };
            home.join(rest)
        }
        None => PathBuf::from(value),
    };
    if named.is_absolute() {
        return Some(named);
    }
    Some(file?.parent()?.join(named))
}
