//! Finds the top of the working tree a folder is in.

use std::path::{Path, PathBuf};

use saw_platform::sandbox::paths::real_path;

use crate::calls::REV_PARSE_TOP_LEVEL;
use crate::write::checkouts::checkouts;
use crate::{Git, Request};

/// Find the top of the working tree a folder is in, none outside every working tree.
pub fn top_of_working_tree(git: &Git, folder: &Path) -> Option<PathBuf> {
    let said = git.output(&Request::new(Some(folder), REV_PARSE_TOP_LEVEL.call())).ok()?;
    let said = String::from_utf8_lossy(&said).into_owned();
    let top = said.trim_end_matches(['\r', '\n']);
    (!top.is_empty()).then(|| PathBuf::from(top))
}

/// Find the top of the working tree a folder is in or is the git folder of, none for a bare repository.
pub fn working_tree_of(git: &Git, folder: &Path) -> Option<PathBuf> {
    top_of_working_tree(git, folder).or_else(|| {
        let git_dir = real_path(folder);
        let mut known = checkouts(git, folder).ok()?.into_iter().map(|(checkout, _)| checkout);
        known.find(|checkout| real_path(&checkout.git_dir) == git_dir).map(|checkout| checkout.worktree)
    })
}
