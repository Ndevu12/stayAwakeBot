//! Tells whether a folder, or the repository it belongs to, holds a file.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use saw_platform::files::same_place;
use saw_platform::sandbox::paths::real_path;

use crate::folder_guard::git_dir_of;
use crate::git_dir_pointers::{common_dir_as_git_reads, is_git_directory};

/// The most links followed on the way to one file, the system's own limit.
const MOST_LINKS: usize = 40;

/// Tell whether a folder, or the repository it belongs to with each of its worktrees, holds a file, or
/// a link on the way to it.
pub fn folder_or_its_repository_holds(folder: &Path, file: &Path) -> bool {
    let own = shared_git_folders(folder).next();
    steps_to(file).iter().any(|step| {
        step.ancestors().any(|at| same_place(at, folder))
            || own.as_deref().is_some_and(|own| step.parent().is_some_and(|above| shared_git_folders(above).any(|holding| same_place(&holding, own))))
    })
}

/// List where the name of a file lies, and where each link on the way to it lies.
fn steps_to(file: &Path) -> Vec<PathBuf> {
    let named = std::path::absolute(file).unwrap_or_else(|_| file.to_path_buf());
    let mut ahead: VecDeque<OsString> = parts(&named);
    let (mut at, mut steps, mut links) = (PathBuf::new(), Vec::new(), 0);
    while let Some(part) = ahead.pop_front() {
        if part == ".." {
            at.pop();
            continue;
        }
        let step = at.join(&part);
        match fs::read_link(&step) {
            Ok(target) if links < MOST_LINKS => {
                links += 1;
                steps.push(step);
                for named in parts(&target).into_iter().rev() {
                    ahead.push_front(named);
                }
            }
            _ => at = step,
        }
    }
    steps.push(at);
    steps
}

/// Split a path into its parts, the start of a whole path one of them.
fn parts(path: &Path) -> VecDeque<OsString> {
    path.components().filter(|part| *part != Component::CurDir).map(|part| part.as_os_str().to_os_string()).collect()
}

/// List the git folders shared by the worktrees of each repository around a folder, the nearest first.
fn shared_git_folders(folder: &Path) -> impl Iterator<Item = PathBuf> {
    let around: Vec<PathBuf> = real_path(folder).ancestors().map(Path::to_path_buf).collect();
    around.into_iter().filter_map(|at| git_dir_of(&at).or_else(|| is_git_directory(&at).then_some(at))).filter_map(|git_dir| common_dir_as_git_reads(&git_dir))
}

/// Find the folder of the nearest repository around a folder, its links followed, None outside one.
pub fn repository_around(folder: &Path) -> Option<PathBuf> {
    real_path(folder).ancestors().find(|at| git_dir_of(at).is_some() || is_git_directory(at)).map(Path::to_path_buf)
}
