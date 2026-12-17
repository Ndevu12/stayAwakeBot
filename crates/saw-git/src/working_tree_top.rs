//! Finds the top of the working tree a folder is in.

use std::path::{Path, PathBuf};

use crate::calls::REV_PARSE_TOP_LEVEL;
use crate::{Git, Request};

/// Find the top of the working tree a folder is in, none outside every working tree.
pub fn top_of_working_tree(git: &Git, folder: &Path) -> Option<PathBuf> {
    let said = git.output(&Request::new(Some(folder), REV_PARSE_TOP_LEVEL.call())).ok()?;
    let top = String::from_utf8_lossy(&said).trim().to_string();
    (!top.is_empty()).then(|| PathBuf::from(top))
}
