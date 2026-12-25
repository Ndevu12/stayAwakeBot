//! What git says a folder holds, kept to the folders a reading would leave out by name.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use saw_git::tracked_content::TrackedContent;
use saw_platform::files::path_of_bytes;

/// Every name git tracks, the tracked files under a left-out folder name, every folder holding one, every
/// untracked entry git ignores, and whether a commit holds every file.
#[derive(Debug, Default)]
pub(super) struct GitAnswer {
    all_committed: bool,
    pub(super) tracked_names: Vec<Vec<u8>>,
    tracked_files: HashSet<PathBuf>,
    tracked_folders: HashSet<PathBuf>,
    ignored: HashSet<PathBuf>,
}

impl GitAnswer {
    /// Keep git's listing, by the test of a left-out folder name.
    pub(super) fn of(held: TrackedContent, listed: &dyn Fn(&str) -> bool) -> GitAnswer {
        let mut answer = GitAnswer::default();
        for path in held.tracked.iter().filter_map(|name| path_of_bytes(name)) {
            if !under_a_listed_folder(&path, listed) {
                continue;
            }
            answer.tracked_folders.extend(path.ancestors().skip(1).filter(|folder| !folder.as_os_str().is_empty()).map(Path::to_path_buf));
            answer.tracked_files.insert(path);
        }
        answer.ignored = held.ignored.iter().filter_map(|name| path_of_bytes(name.strip_suffix(b"/").unwrap_or(name))).collect();
        answer.tracked_names = held.tracked;
        answer
    }

    /// Answer for a folder written out from a commit.
    pub(super) fn all_committed() -> GitAnswer {
        GitAnswer { all_committed: true, ..GitAnswer::default() }
    }

    /// Tell whether git tracks a file at a path relative to the root.
    pub(super) fn tracks(&self, relative: &Path) -> bool {
        self.all_committed || self.tracked_files.contains(relative)
    }

    /// Tell whether a folder at a path relative to the root is or holds something git tracks.
    pub(super) fn holds_tracked(&self, relative: &Path) -> bool {
        self.all_committed || self.tracked_folders.contains(relative) || self.tracked_files.contains(relative)
    }

    /// Tell whether git ignores an entry at a path relative to the root, or a folder above it.
    pub(super) fn is_ignored(&self, relative: &Path) -> bool {
        relative.ancestors().any(|entry| self.ignored.contains(entry))
    }
}

fn under_a_listed_folder(path: &Path, listed: &dyn Fn(&str) -> bool) -> bool {
    let folders = path.parent().map(Path::components).into_iter().flatten();
    folders.into_iter().any(|part| matches!(part, Component::Normal(name) if name.to_str().is_some_and(listed)))
}
