//! Finds the repository git runs a pre-push hook in, bare or not.

use std::path::{Path, PathBuf};

use crate::calls::{REV_PARSE_ABSOLUTE_GIT_DIR, REV_PARSE_COMMON_DIR, REV_PARSE_TOP_LEVEL};
use crate::own_view::OwnView;
use crate::{Git, Pass};

/// The repository a push leaves from: its git folder, its common git folder and its working tree, none when bare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushingRepository {
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    pub top: Option<PathBuf>,
}

/// Find the repository a folder lies in. Gives None when git could not name its git folders.
pub fn pushing_repository(git: &Git, pass: Option<&Pass>, folder: &Path) -> Option<PushingRepository> {
    let view = OwnView::new(git, pass, folder);
    let named = |text: Option<String>| text.map(|text| text.trim().to_string()).filter(|text| !text.is_empty()).map(PathBuf::from);
    let git_dir = named(view.answer(REV_PARSE_ABSOLUTE_GIT_DIR.call()));
    let common_dir = named(view.answer(REV_PARSE_COMMON_DIR.call()));
    let top = named(view.answer(REV_PARSE_TOP_LEVEL.call()));
    Some(PushingRepository { git_dir: git_dir?, common_dir: common_dir?, top })
}
