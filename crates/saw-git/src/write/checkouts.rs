//! Finds every checkout of a repository and what each has checked out, from the files git keeps.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::paths::real_path;

use crate::calls::{CONFIG_BARE, CONFIG_WORKTREE, REV_PARSE_COMMON_DIR_AS_WRITTEN};
use crate::{Git, Request};

/// A working tree and the git folder holding its HEAD and index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkout {
    pub worktree: PathBuf,
    pub git_dir: PathBuf,
}

/// List every checkout of `repo` with what its HEAD file names, or why its git folder was not found.
pub fn checkouts(git: &Git, repo: &Path) -> io::Result<Vec<(Checkout, String)>> {
    let named = text(git, repo, REV_PARSE_COMMON_DIR_AS_WRITTEN.call());
    if named.is_empty() {
        return Err(io::Error::other("its git directory could not be found"));
    }
    let common = real_path(&anchored(repo, Path::new(&named)));
    let mut found = Vec::new();
    if let Some(worktree) = main_worktree(git, repo, &common) {
        found.push((Checkout { worktree, git_dir: common.clone() }, read(&common.join("HEAD"))?));
    }
    let linked = common.join("worktrees");
    if linked.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&linked)?.map(|entry| entry.map(|entry| entry.path())).collect::<io::Result<_>>()?;
        entries.sort();
        for entry in entries {
            let pointer = read(&entry.join("gitdir"))?;
            if pointer.is_empty() {
                continue;
            }
            let worktree = Path::new(&pointer).parent().map(Path::to_path_buf).unwrap_or_default();
            let head = read(&entry.join("HEAD"))?;
            found.push((Checkout { worktree, git_dir: entry }, head));
        }
    }
    Ok(found)
}

/// Find the checkout that has `branch` checked out, None when none does.
pub fn checked_out_at(git: &Git, repo: &Path, branch: &str) -> io::Result<Option<Checkout>> {
    let wanted = format!("ref: refs/heads/{branch}");
    Ok(checkouts(git, repo)?.into_iter().find(|(_, head)| *head == wanted).map(|(checkout, _)| checkout))
}

/// Give a repository's main working tree: the one its settings name, or the folder above a `.git`
/// common folder, never one of a bare repository.
fn main_worktree(git: &Git, repo: &Path, common: &Path) -> Option<PathBuf> {
    if text(git, repo, CONFIG_BARE.call()) == "true" {
        return None;
    }
    let configured = text(git, repo, CONFIG_WORKTREE.call());
    if !configured.is_empty() {
        return Some(real_path(&anchored(common, Path::new(&configured))));
    }
    common.file_name().is_some_and(|name| name == ".git").then(|| common.parent().map(Path::to_path_buf)).flatten()
}

fn text(git: &Git, repo: &Path, call: crate::Call) -> String {
    git.run(&Request::new(Some(repo), call)).ok().filter(|done| done.succeeded()).map(|done| String::from_utf8_lossy(&done.stdout).trim().to_string()).unwrap_or_default()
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
