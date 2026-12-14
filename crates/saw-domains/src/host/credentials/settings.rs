//! Collects the git settings that can set up a credential helper, from the three places git takes
//! them: the operator's own settings, the environment, and a repository's own settings files.

use std::path::{Path, PathBuf};

use saw_git::operator_settings::{file_settings_with_origin, file_turns_on, settings_with_origin, SettingEntry};
use saw_git::git_dir_pointers::{common_dir, gitfile_target, is_git_directory};
use saw_git::operator_scopes::there_but_unreadable;
use saw_git::settled_paths::settled_path;
use saw_platform::account::home_of_user;
use saw_platform::files::presence::{exists, is_folder, is_regular_file};
use saw_utils::characters::lowercase_text;
use saw_utils::numbers::int_from_text;
use saw_utils::shell_words::{split, Splitting};

use super::CredentialHost;

/// The operator's settings that set up a helper or bring in another settings file.
pub const HELPER_SETTINGS: &str = r"^(credential\.(.*\.)?helper|include(if\..+)?\.path)$";

/// A repository's own settings that set up a helper or bring in another settings file.
pub const REPOSITORY_HELPER_SETTINGS: &str = r"^(credential\.(.*\.)?helper|include(if\..+)?\.path)$";

/// The variables that point the operator's git at a repository or settings file of their own.
pub const GIT_LOCATION_VARIABLES: &[&str] = &["GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY", "GIT_CONFIG"];

/// Where git says an environment setting was set.
const COMMAND_LINE: &str = "command line:";
const MOST_ENVIRONMENT_ENTRIES: i64 = 10_000;

/// Tell whether a path is a regular file, failing closed: a path whose kind cannot be told is not
/// called absent. Takes the path. Returns the answer, or none when it could not be told.
pub fn is_file(path: &Path) -> Option<bool> {
    is_regular_file(path).ok()
}

/// Write a key in git's printed form: section and name in lower case, a subsection kept. Takes the
/// key. Returns it.
pub fn canonical_key(key: &str) -> String {
    let (section, rest) = key.split_once('.').unwrap_or((key, ""));
    match rest.rsplit_once('.') {
        Some((subsection, name)) => format!("{}.{subsection}.{}", lowercase_text(section), lowercase_text(name)),
        None => format!("{}.{}", lowercase_text(section), lowercase_text(rest)),
    }
}

fn names_helper_or_include(key: &str) -> bool {
    (key.starts_with("credential.") && key.ends_with(".helper"))
        || key == "include.path"
        || (key.starts_with("includeif.") && key.ends_with(".path"))
}

fn entry(key: &str, value: Option<&str>) -> SettingEntry {
    SettingEntry { origin: COMMAND_LINE.to_string(), key: canonical_key(key), value: value.map(str::to_string) }
}

/// Read one variable in the text Python's `os.environ` holds for it, each byte that is not text
/// written in the replacement character, like the words of `GIT_CONFIG_PARAMETERS`. Takes what
/// the check looks at and the name. Returns the value, or none when it is unset.
fn setting_variable(host: &CredentialHost, name: &str) -> Option<String> {
    host.env.text(name).map(|value| value.with_surrogates_replaced())
}

/// List the helper and include settings git takes from the environment, in git's order: those of
/// `GIT_CONFIG_COUNT`, then those of `GIT_CONFIG_PARAMETERS`. Each variable is read in the
/// operating system's form: one that is not UTF-8 is read, never passed over as unset. Takes what
/// the check looks at. Returns them, or none when the environment holds settings git would refuse.
pub fn environment_entries(host: &CredentialHost) -> Option<Vec<SettingEntry>> {
    let mut entries = Vec::new();
    if let Some(count) = setting_variable(host, "GIT_CONFIG_COUNT").filter(|count| !count.is_empty()) {
        let total = int_from_text(&count, 10).ok()?.to_i64()?;
        if !(0..=MOST_ENVIRONMENT_ENTRIES).contains(&total) {
            return None;
        }
        for index in 0..total {
            let key = setting_variable(host, &format!("GIT_CONFIG_KEY_{index}")).filter(|key| !key.is_empty())?;
            let value = setting_variable(host, &format!("GIT_CONFIG_VALUE_{index}"))?;
            entries.push(entry(&key, Some(&value)));
        }
    }
    if let Some(parameters) = host.env.text("GIT_CONFIG_PARAMETERS").filter(|given| !given.view().is_empty()) {
        let words = split(parameters.view(), Splitting { operators: false, comments: false }).ok()?;
        for word in words {
            let word = word.with_surrogates_replaced();
            match word.split_once('=') {
                Some((key, value)) => entries.push(entry(key, Some(value))),
                None => entries.push(entry(&word, None)),
            }
        }
    }
    entries.retain(|found| names_helper_or_include(&found.key));
    Some(entries)
}

/// Tell whether the environment the check reads points git at a repository or settings file of
/// its own, through a non-empty `GIT_DIR`, `GIT_COMMON_DIR`, `GIT_WORK_TREE`,
/// `GIT_OBJECT_DIRECTORY` or `GIT_CONFIG`, read in the operating system's form: a value that is
/// not UTF-8 counts as set. Takes what the check looks at. Returns the answer.
pub fn names_git_locations(host: &CredentialHost) -> bool {
    GIT_LOCATION_VARIABLES.iter().any(|name| host.env.os_value(name).is_some_and(|value| !value.is_empty()))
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

/// Tell whether every process reads the same file for an include: its target settles without a
/// per-process path, and is either absent for every process or a readable regular file. Takes what
/// the check looks at and the include. Returns the answer.
fn include_read_alike(host: &CredentialHost, include: &SettingEntry) -> bool {
    let Some(value) = include.value.as_deref().filter(|value| !value.is_empty()) else { return false };
    let Some(settled) = include_target(host, &include.origin, value).and_then(|target| settled_path(&target)) else { return false };
    exists(&settled).is_ok() && !there_but_unreadable(&settled)
}

/// Name the file an include brings in, the way git names it: `~/` under `HOME`, `~user/` under
/// that user's home, and a relative path under the folder of the file that includes it. Takes what
/// the check looks at, where the include was set, and its value. Returns the file, or none when it
/// cannot be named.
fn include_target(host: &CredentialHost, origin: &str, value: &str) -> Option<PathBuf> {
    if value.starts_with("%(") {
        return None;
    }
    let named = match value.strip_prefix('~') {
        Some(rest) => {
            let (user, rest) = rest.split_once('/').unwrap_or((rest, ""));
            let home = if user.is_empty() {
                host.env.untrimmed_path("HOME")?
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
    Some(Path::new(origin.strip_prefix("file:")?).parent()?.join(named))
}
