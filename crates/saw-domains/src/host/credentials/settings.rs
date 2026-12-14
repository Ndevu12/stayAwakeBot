//! Collects the git settings that can set up a credential helper, from the three places git takes
//! them: the operator's own settings, the environment, and a repository's own settings files.

use std::io::Read;
use std::path::{Path, PathBuf};

use saw_git::operator_settings::{file_settings_with_origin, file_turns_on, settings_with_origin, SettingEntry};
use saw_git::settled_paths::settled_path;
use saw_platform::files::presence::{exists, is_folder, is_regular_file};
use saw_platform::files::{open_regular, read_regular, Follow};
use saw_utils::characters::lowercase_text;
use saw_utils::numbers::int_from_text;
use saw_utils::program_text::stripped;
use saw_utils::shell_words::{split, Splitting};

use super::CredentialHost;

/// The operator's settings that set up a helper or bring in another settings file.
pub const HELPER_SETTINGS: &str = r"^(credential\.(.*\.)?helper|includeif\..+\.path)$";

/// A repository's own settings that set up a helper or bring in another settings file.
pub const REPOSITORY_HELPER_SETTINGS: &str = r"^(credential\.(.*\.)?helper|include(if\..+)?\.path)$";

/// Where git says an environment setting was set.
const COMMAND_LINE: &str = "command line:";
const MOST_ENVIRONMENT_ENTRIES: i64 = 10_000;
const POINTER_CHARACTERS: usize = 4096;
const MOST_POINTER_BYTES: u64 = 4 * POINTER_CHARACTERS as u64;
const MOST_COMMONDIR_BYTES: u64 = 1 << 20;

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

/// List the helper and include settings git takes from the environment, in git's order: those of
/// `GIT_CONFIG_COUNT`, then those of `GIT_CONFIG_PARAMETERS`. Takes what the check looks at.
/// Returns them, or none when the environment holds settings git would refuse.
pub fn environment_entries(host: &CredentialHost) -> Option<Vec<SettingEntry>> {
    let variables = host.env.variables();
    let mut entries = Vec::new();
    if let Some(count) = variables.get("GIT_CONFIG_COUNT").filter(|count| !count.is_empty()) {
        let total = int_from_text(count, 10).ok()?.to_i64()?;
        if !(0..=MOST_ENVIRONMENT_ENTRIES).contains(&total) {
            return None;
        }
        for index in 0..total {
            let key = variables.get(&format!("GIT_CONFIG_KEY_{index}")).filter(|key| !key.is_empty())?;
            let value = variables.get(&format!("GIT_CONFIG_VALUE_{index}"))?;
            entries.push(entry(key, Some(value)));
        }
    }
    if let Some(parameters) = variables.get("GIT_CONFIG_PARAMETERS").filter(|given| !given.is_empty()) {
        let words = split(parameters.as_str(), Splitting { operators: false, comments: false }).ok()?;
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

fn pointed_git_dir(repo: &Path, dot_git: &Path) -> Option<PathBuf> {
    let (file, _) = open_regular(dot_git, Follow::Links, None).ok()?;
    let mut bytes = Vec::new();
    file.take(MOST_POINTER_BYTES).read_to_end(&mut bytes).ok()?;
    let text: String = String::from_utf8_lossy(&bytes).chars().take(POINTER_CHARACTERS).collect();
    let target = text.strip_prefix("gitdir:")?;
    settling(repo.join(stripped(target)))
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
/// names it. Takes what the check looks at and the repository. Returns them, or none for an
/// unreadable git directory, a path that does not settle into one every process opens, or a
/// settings file that is there but is not a regular file.
pub fn repository_config_files(host: &CredentialHost, repo: &Path) -> Option<Vec<PathBuf>> {
    let dot_git = settling(repo.join(".git"))?;
    let git_dir = if is_folder(&dot_git).ok()? {
        dot_git
    } else if !is_file(&dot_git)? {
        return None;
    } else {
        pointed_git_dir(repo, &dot_git)?
    };
    let commondir = git_dir.join("commondir");
    let common = if is_file(&commondir)? {
        let named = read_regular(&commondir, MOST_COMMONDIR_BYTES, Follow::Links, None).ok()?;
        settling(git_dir.join(stripped(&String::from_utf8_lossy(&named))))?
    } else {
        git_dir.clone()
    };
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

/// List the operator's own helper and include settings, outside any repository. Takes what the
/// check looks at. Returns them, or none when git could not read them.
pub fn operator_entries(host: &CredentialHost) -> Option<Vec<SettingEntry>> {
    settings_with_origin(host.git, &["--get-regexp", HELPER_SETTINGS])
}
