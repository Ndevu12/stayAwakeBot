//! Tells whether a git command's repository plainly starts no program of its own, read from its files
//! and one listing of the operator's own settings. Anything not read plainly is not vouched for.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::exec_keys::rule_for;
use super::fingerprint::{runs_a_program, saws_own_hook};
use super::origins::{controlled_by_a_repository, is_operator_scope};
use super::pin::{Judged, Judgement};
use super::{paths, surface, Environment};
use crate::git_dir_pointers;
use crate::command_typing::git_reads::{Call, Git};
use crate::command_typing::{command_line, typed_command};

const HOOKS_KEY: &str = "core.hookspath";
const WORK_TREE_KEY: &str = "core.worktree";
const BARE_KEY: &str = "core.bare";
const OTHER_VIEWS: [&str; 4] = ["commondir", "gitdir", "config.worktree", "worktrees"];
const NEVER_RUN_SUFFIX: &str = ".sample";
const SETTINGS_LIMIT: u64 = 1 << 16;
const NAMES_A_REPOSITORY: [&str; 9] = ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS"];
const GIVES_SETTINGS_PREFIXES: [&str; 3] = ["GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"];
const TOP_FOLDER: &str = "/";
const OPERATOR_SECTIONS: [&str; 2] = ["include.", "includeif."];

/// Tell whether a git command run in a folder with an environment acts on a repository that
/// plainly starts no program of its own, asking git only for the operator's own settings.
pub fn starts_no_program(git: &Git, folder: &Path, args: &[String], environ: &Environment) -> bool {
    starts_no_program_in(git, folder, args, environ).is_some()
}

/// Tell the same, giving the repository read plainly, none when the command acts on none, unread when it needs none.
pub fn starts_no_program_in(git: &Git, folder: &Path, args: &[String], environ: &Environment) -> Option<Judgement> {
    if typed_command::needs_no_repository(args) {
        return Some(Judgement::Unread);
    }
    if names_a_repository_or_settings(environ) {
        return None;
    }
    let located = command_line::read(args, folder, &|_, _| None);
    let command = typed_command::read(args, environ).ok()?;
    if !located.readable || command.names_its_repository() || !command.settings.is_empty() || !operator_names_nothing(git) {
        return None;
    }
    let place = located.folder.clone().unwrap_or_else(|| folder.to_path_buf());
    match git_folder(&paths::real_path(&place))? {
        Some(git_dir) => {
            let work_tree = git_dir.parent().unwrap_or(&git_dir);
            let plain = own_settings_name_nothing(&git_dir, environ) && only_known_hooks(&git_dir.join("hooks"), environ)
                && !surface::reaches_another_repository(git, &git_dir, work_tree, environ);
            plain.then(|| Judged::of(&git_dir, &git_dir, Some(work_tree)).ok().map(Judgement::Repository))?
        }
        None => Some(Judgement::NoRepository),
    }
}

/// Tell whether an environment names a repository, its parts or settings for git to use.
pub(super) fn names_a_repository_or_settings(environ: &Environment) -> bool {
    environ.keys().any(|name| NAMES_A_REPOSITORY.contains(&name.as_str()) || GIVES_SETTINGS_PREFIXES.iter().any(|prefix| name.starts_with(prefix)))
}

/// Find the `.git` folder at or above a folder, every link resolved: Some(None) with no repository,
/// None for a repository not read plainly or a folder git could take for a git directory.
fn git_folder(start: &Path) -> Option<Option<PathBuf>> {
    for at in start.ancestors() {
        if git_dir_pointers::may_be_a_git_directory(at) {
            return None;
        }
        let dot_git = at.join(".git");
        if paths::lexists(&dot_git) {
            let plain = fs::symlink_metadata(&dot_git).is_ok_and(|found| found.is_dir()) && git_dir_pointers::is_git_directory(&dot_git);
            let one_view = !OTHER_VIEWS.iter().any(|part| paths::lexists(&dot_git.join(part)));
            return (plain && one_view).then_some(Some(dot_git));
        }
    }
    Some(None)
}

/// Tell whether the operator's own settings, listed by git from the top folder, name no hooks folder and
/// no other settings file and come from no file a repository controls. False when git cannot list them.
fn operator_names_nothing(git: &Git) -> bool {
    let top = Path::new(TOP_FOLDER);
    let listed = git.answer(&Call::settings(Some(top), &["config", "--list", "--show-origin", "--show-scope", "--name-only", "-z"]));
    let Some(listed) = listed.succeeded() else { return false };
    let text = String::from_utf8_lossy(listed);
    let fields: Vec<&str> = text.split('\0').collect();
    fields.chunks_exact(3).all(|triple| {
        let (scope, origin, key) = (triple[0], triple[1], triple[2].to_lowercase());
        let names_a_file = key == HOOKS_KEY || OPERATOR_SECTIONS.iter().any(|section| key.starts_with(section));
        !is_operator_scope(scope) || !(names_a_file || controlled_by_a_repository(scope, origin, top, None))
    })
}

/// Tell whether a repository's own settings file plainly names no program and no other settings file.
fn own_settings_name_nothing(git_dir: &Path, environ: &Environment) -> bool {
    let Ok(Some(text)) = settings_text(&git_dir.join("config")) else { return false };
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.ends_with('\\') {
            return false;
        }
        if let Some(header) = line.strip_prefix('[') {
            match section_named(header) {
                Some(named) => section = named,
                None => return false,
            }
            continue;
        }
        let (key, value) = match line.split_once('=') {
            Some((key, value)) => (key.trim(), Some(value.trim())),
            None => (line, None),
        };
        let plain_key = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if section.is_empty() || !plain_key || value.is_some_and(|value| value.contains(['"', '#', ';', '\\'])) {
            return false;
        }
        let listed = format!("{section}.{}", key.to_ascii_lowercase());
        if listed == HOOKS_KEY || listed == WORK_TREE_KEY || (listed == BARE_KEY && value != Some("false")) {
            return false;
        }
        if let (Some(rule), Some(value)) = (rule_for(&listed), value) {
            if runs_a_program(rule, &listed, value, environ) {
                return false;
            }
        }
    }
    true
}

/// Read a section header after its `[` the way git lists its section, None for one naming another
/// settings file or one not read plainly.
fn section_named(header: &str) -> Option<String> {
    let header = header.strip_suffix(']')?;
    let (name, subsection) = match header.split_once(' ') {
        None => (header, None),
        Some((name, rest)) => {
            let inner = rest.trim().strip_prefix('"')?.strip_suffix('"')?;
            if inner.contains(['"', '\\']) {
                return None;
            }
            (name, Some(inner))
        }
    };
    let lowered = name.to_ascii_lowercase();
    let plain = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if !plain || lowered == "include" || lowered == "includeif" {
        return None;
    }
    Some(match subsection {
        Some(subsection) => format!("{lowered}.{subsection}"),
        None => lowered,
    })
}

/// Tell whether a hooks folder holds nothing but the examples git writes and the hooks saw installs.
fn only_known_hooks(folder: &Path, environ: &Environment) -> bool {
    let listing = match fs::read_dir(folder) {
        Ok(listing) => listing,
        Err(error) => return error.kind() == ErrorKind::NotFound,
    };
    listing.into_iter().all(|child| {
        let Ok(child) = child else { return false };
        let name = child.file_name();
        if name.to_string_lossy().ends_with(NEVER_RUN_SUFFIX) {
            return true;
        }
        let path = child.path();
        fs::symlink_metadata(&path).is_ok_and(|found| found.is_file())
            && saws_own_hook(Path::new(&name), environ).is_some_and(|own| fs::read(&path).is_ok_and(|bytes| bytes == own))
    })
}

/// Read a settings file of a plain size: its text, None for a missing file, or an error.
fn settings_text(file: &Path) -> Result<Option<String>, ()> {
    match fs::metadata(file) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Ok(found) if found.is_file() && found.len() <= SETTINGS_LIMIT => fs::read_to_string(file).map(Some).map_err(|_| ()),
        _ => Err(()),
    }
}
