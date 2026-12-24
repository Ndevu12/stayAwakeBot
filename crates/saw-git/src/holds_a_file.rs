//! Tells whether a folder, or the repository it belongs to, holds a file.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use saw_platform::files::{path_of_bytes, same_place};
use saw_platform::sandbox::paths::real_path;

use crate::folder_guard::git_dir_of;
use crate::git_dir_pointers::{common_dir_as_git_reads, is_git_directory};

/// The most links followed on the way to one file, the system's own limit.
const MOST_LINKS: usize = 40;

/// The file in which a repository names its submodules.
const SUBMODULES_FILE: &str = ".gitmodules";

/// Tell whether a file, or a link on the way to it, lies in a folder, in any worktree of the repository around
/// that folder, or in a repository it is a submodule of.
pub fn folder_or_its_repository_holds(folder: &Path, file: &Path) -> bool {
    let deciding = git_folders_deciding(folder);
    let holds = |above: &Path| shared_git_folders(above).any(|holding| deciding.iter().any(|own| same_place(&holding, own)));
    steps_to(file).iter().any(|step| step.ancestors().any(|at| same_place(at, folder)) || step.parent().is_some_and(holds))
}

/// Tell whether a file, or a link on the way to it, lies in a working tree of the repository kept in a git folder, or in a repository
/// it is a submodule of.
pub fn a_working_tree_holds(git_dir: &Path, file: &Path) -> bool {
    let deciding = common_dir_as_git_reads(git_dir).map(with_those_above).unwrap_or_default();
    steps_to(file).iter().filter_map(|step| step.parent()).any(|above| shared_git_folders(above).any(|holding| deciding.iter().any(|own| same_place(&holding, own))))
}

/// Tell whether one of the files a repository tracks, by its name in the working tree, is a file or a link on the way to it.
pub fn a_tracked_file_leads_to(root: &Path, tracked: &BTreeSet<Vec<u8>>, file: &Path) -> bool {
    let steps = steps_to(file);
    let last = |path: &Path| path.file_name().map(|name| name.to_string_lossy().to_lowercase());
    tracked.iter().filter_map(|name| path_of_bytes(name)).any(|name| steps.iter().any(|step| last(step) == last(&name) && same_place(&root.join(&name), step)))
}

/// List the git folder of the repository around a folder, shared by its worktrees, then those of the
/// repositories it is a submodule of, or lies in with no working tree.
fn git_folders_deciding(folder: &Path) -> Vec<PathBuf> {
    let Some((top, git_dir)) = nearest_repository(folder) else { return Vec::new() };
    let Some(own) = common_dir_as_git_reads(&git_dir) else { return Vec::new() };
    let mut deciding = with_those_above(own);
    let part_of = |above: &Path| git_dir == top || names_as_a_submodule(above, &top);
    if let Some((above, _)) = top.parent().and_then(nearest_repository).filter(|(above, _)| part_of(above)) {
        deciding.extend(git_folders_deciding(&above));
    }
    deciding
}

/// List a git folder, then each one it is kept in: a submodule's is kept in that of the repository above it.
fn with_those_above(own: PathBuf) -> Vec<PathBuf> {
    let above: Vec<PathBuf> = real_path(&own).ancestors().skip(1).filter(|at| is_git_directory(at)).filter_map(common_dir_as_git_reads).collect();
    std::iter::once(own).chain(above).collect()
}

/// Tell whether a repository's `.gitmodules` may name a folder inside it, the quoting of its text left out.
fn names_as_a_submodule(repository: &Path, folder: &Path) -> bool {
    let unquoted = |bytes: &[u8]| -> Vec<u8> { bytes.iter().copied().filter(|byte| !matches!(byte, b'"' | b'\\')).collect() };
    let Ok(within) = folder.strip_prefix(repository) else { return false };
    let names: Vec<&[u8]> = within.components().map(|part| part.as_os_str().as_encoded_bytes()).collect();
    let named = unquoted(&names.join(&b'/'));
    !named.is_empty() && fs::read(repository.join(SUBMODULES_FILE)).is_ok_and(|text| unquoted(&text).windows(named.len()).any(|part| part == named))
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
    repositories_around(folder).filter_map(|(_, git_dir)| common_dir_as_git_reads(&git_dir))
}

/// List each repository around a folder, its links followed, by its folder and git folder, the nearest first.
fn repositories_around(folder: &Path) -> impl Iterator<Item = (PathBuf, PathBuf)> {
    let around: Vec<PathBuf> = real_path(folder).ancestors().map(Path::to_path_buf).collect();
    around.into_iter().filter_map(|at| git_dir_of(&at).or_else(|| is_git_directory(&at).then(|| at.clone())).map(|git_dir| (at, git_dir)))
}

fn nearest_repository(folder: &Path) -> Option<(PathBuf, PathBuf)> {
    repositories_around(folder).next()
}

/// List the folder of each repository around a file, or around a link on the way to it, links followed.
pub fn repositories_holding(file: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    for (repository, _) in steps_to(file).iter().filter_map(|step| step.parent()).flat_map(repositories_around) {
        if !found.contains(&repository) {
            found.push(repository);
        }
    }
    found
}

/// Find the folder of the nearest repository around a folder, its links followed, None outside one.
pub fn repository_around(folder: &Path) -> Option<PathBuf> {
    nearest_repository(folder).map(|(repository, _)| repository)
}
