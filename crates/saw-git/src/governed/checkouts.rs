//! Reads which of a repository's checkouts has which branch checked out, from the files git keeps.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::paths::real_path;

use super::text_of;
use crate::calls::{CONFIG_BARE, CONFIG_WORKTREE, REV_PARSE_COMMON_DIR_AS_WRITTEN};
use crate::{Git, Request};

/// List every checkout of a repository: the git folder holding its HEAD, and what that HEAD names.
pub(super) fn checkouts(git: &Git, repo: &Path) -> io::Result<Vec<(PathBuf, String)>> {
    let named = text_of(git, &Request::new(Some(repo), REV_PARSE_COMMON_DIR_AS_WRITTEN.call()));
    if named.is_empty() {
        return Err(io::Error::other("its git directory could not be found"));
    }
    let common = real_path(&anchored(repo, Path::new(&named)));
    let mut found = Vec::new();
    if has_a_main_worktree(git, repo, &common) {
        found.push((common.clone(), read(&common.join("HEAD"))?));
    }
    let linked = common.join("worktrees");
    if linked.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&linked)?.map(|entry| entry.map(|entry| entry.path())).collect::<io::Result<_>>()?;
        entries.sort();
        for entry in entries {
            if read(&entry.join("gitdir"))?.is_empty() {
                continue;
            }
            let head = read(&entry.join("HEAD"))?;
            found.push((entry, head));
        }
    }
    Ok(found)
}

/// Tell whether a repository has a main working tree: one its settings name, or the folder above a
/// `.git` common folder, and never when it is bare.
fn has_a_main_worktree(git: &Git, repo: &Path, common: &Path) -> bool {
    if text_of(git, &Request::new(Some(repo), CONFIG_BARE.call())) == "true" {
        return false;
    }
    !text_of(git, &Request::new(Some(repo), CONFIG_WORKTREE.call())).is_empty() || common.file_name().is_some_and(|name| name == ".git")
}

fn anchored(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() { path.to_path_buf() } else { base.join(path) }
}

/// Read a file's trimmed text, empty when it or its folder is missing.
fn read(path: &Path) -> io::Result<String> {
    match fs::read(path) {
        Ok(data) => Ok(String::from_utf8_lossy(&data).trim().to_string()),
        Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => Ok(String::new()),
        Err(error) => Err(error),
    }
}
