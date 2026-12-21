//! Names where git runs for each view of a repository, and asks git which settings files it reads
//! at one of them.

use std::path::{Path, PathBuf};

use super::asking::RepositorySettings;
use super::config::Reader;
use super::places::{Identity, file_identity};
use super::reading::Reading;
use crate::waiting::is_git_directory;
use crate::{Git, Pass};

/// List where git runs for every view of a working tree's repository: the tree, the main working tree
/// and each linked worktree, each as its tree or else its git folder, and none for no repository.
pub fn repository_views(git: &Git, pass: Option<&Pass>, work_tree: &Path) -> Vec<PathBuf> {
    let mut reader = Reader::new(git, pass);
    let Some(git_dir) = reader.git_dir_of(work_tree).or_else(|| is_git_directory(work_tree).then(|| work_tree.to_path_buf())) else { return Vec::new() };
    let common_dir = reader.common_dir_of(&git_dir);
    let mut scratch = Reading::default();
    let entries = reader.repo_config(&git_dir, &common_dir, &mut scratch, None, None);
    let main = reader.main_worktree(&common_dir, &entries);
    let mut views = vec![(git_dir.clone(), work_tree.to_path_buf()), (common_dir.clone(), main.unwrap_or_else(|| common_dir.clone()))];
    views.extend(reader.linked_worktrees(&common_dir, &mut scratch));
    let mut seen: Vec<Identity> = Vec::new();
    let mut places = Vec::new();
    for (view_git_dir, tree) in views {
        let place = if tree == view_git_dir || reader.belongs(&tree, &view_git_dir) { tree } else { view_git_dir.clone() };
        let identity = file_identity(&view_git_dir);
        if !seen.contains(&identity) {
            seen.push(identity);
            places.push(place);
        }
    }
    places
}

/// Ask git which settings files it reads at a place, in the repository's own scopes. None when git did not answer.
pub fn repository_settings(git: &Git, pass: Option<&Pass>, place: &Path) -> Option<RepositorySettings> {
    Reader::new(git, pass).repository_settings(place)
}
