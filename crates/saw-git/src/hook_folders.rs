//! Asks git about the hooks folders of repositories: where a repository runs its hooks from, whether
//! its settings move them, and whether a folder lies inside a git folder or a working tree.

use std::path::{Path, PathBuf};

use saw_platform::sandbox::paths::{expand_user_path, tidy};
use saw_utils::program_text::{decoded_text, stripped};

use crate::calls::{CONFIG_REPOSITORY_BOOLEAN, CONFIG_REPOSITORY_HOOKS_PATH, REV_PARSE_COMMON_DIR, REV_PARSE_IN_GIT_DIR, REV_PARSE_IN_WORK_TREE};
use crate::exec_paths::hooks_folder;
use crate::{Git, Request};

/// Name the folder git runs a repository's hooks from, whole, or none when git cannot say.
pub fn repository_hooks_folder(git: &Git, repo: &Path, home: &Path) -> Option<PathBuf> {
    let answer = hooks_folder(git, repo)?;
    let named = expand_user_path(&answer, home);
    Some(if named.is_absolute() { named } else { tidy(repo.join(named)) })
}

/// Name the hooks folder inside a repository's own git folder, whatever its settings say, or none
/// when git cannot say.
pub fn repository_own_hooks_folder(git: &Git, repo: &Path, home: &Path) -> Option<PathBuf> {
    let done = git.run(&Request::new(Some(repo), REV_PARSE_COMMON_DIR.call())).ok().filter(|done| done.succeeded())?;
    let answer = stripped(&decoded_text(&done.stdout)).to_string();
    if answer.is_empty() {
        return None;
    }
    let named = expand_user_path(Path::new(&answer), home);
    Some(if named.is_absolute() { named } else { tidy(repo.join(named)) }.join("hooks"))
}

/// Tell whether a repository's settings set `core.hooksPath`, even to nothing.
pub fn repository_redirects_hooks(git: &Git, repo: &Path) -> bool {
    git.run(&Request::new(Some(repo), CONFIG_REPOSITORY_HOOKS_PATH.call())).is_ok_and(|done| done.succeeded())
}

/// Tell whether a repository's settings turn a boolean setting off, false for no answer.
pub fn repository_turns_off(git: &Git, repo: &Path, setting: &str) -> bool {
    let Ok(done) = git.run(&Request::new(Some(repo), CONFIG_REPOSITORY_BOOLEAN.with(&[setting]))) else { return false };
    done.succeeded() && stripped(&decoded_text(&done.stdout)) == "false"
}

/// Tell whether git counts a path inside a repository's git folder, false for no answer.
pub fn inside_a_git_directory(git: &Git, path: &Path) -> bool {
    match git.run(&Request::new(Some(path), REV_PARSE_IN_GIT_DIR.call())) {
        Ok(done) if done.succeeded() => stripped(&decoded_text(&done.stdout)) == "true",
        _ => false,
    }
}

/// Tell whether git answers the working-tree question at a path without an error: true for a place
/// inside a repository and when git gives no answer.
pub fn answers_inside_a_repository(git: &Git, path: &Path) -> bool {
    git.run(&Request::new(Some(path), REV_PARSE_IN_WORK_TREE.call())).map_or(true, |done| done.succeeded())
}
