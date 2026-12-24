//! Lists what git would execute for a repository: configured commands, hooks, and the includes
//! that decide which of them apply. Reads configuration as data and never runs it.

mod asking;
pub mod config;
pub mod keys;
mod join;
mod layout;
mod parsing;
pub mod places;
mod reading;
mod surface;
mod views;
mod with_git;

use std::path::Path;

use saw_platform::files::StandsIn;
use saw_platform::files::presence::anything_at;
use saw_platform::sandbox::paths::tidy;

pub use config::list_config_file;
pub use keys::{ExecKey, exec_keys, rule_for};
pub use asking::RepositorySettings;
pub use layout::{git_folders, own_places};
pub use surface::{ConfiguredCommand, ExecSurface, Hook, Include, Runs};
pub use views::{repository_settings, repository_views};

use crate::waiting::is_git_directory;
use crate::{Git, Pass};
use config::Reader;

/// Read what git would execute for a working tree: by parsing the repository's settings, and then
/// with git for the repository and every submodule at any depth, each in every view of it. Takes
/// the git handle, the pass git is asked within or none, and the tree. Returns the surface, with
/// what could not be read listed in `unexamined`, or none for a folder that is no git working tree.
pub fn read_exec_surface(git: &Git, pass: Option<&Pass>, work_tree: &Path) -> Option<ExecSurface> {
    surface_read_by(Reader::new(git, pass), work_tree)
}

/// Read what git would execute for a repository with a copy's files checked out, each path named as in the repository. None for one with no working tree.
pub fn read_exec_surface_with(git: &Git, pass: Option<&Pass>, repository: &Path, stands_in: &StandsIn) -> Option<ExecSurface> {
    anything_at(&repository.join(".git")).then(|| surface_read_by(Reader::new(git, pass).with_a_copy_in_place(stands_in.clone()), repository)).flatten()
}

fn surface_read_by(mut reader: Reader<'_>, work_tree: &Path) -> Option<ExecSurface> {
    let root = tidy(work_tree.to_path_buf());
    let parsed = reader.read_by_parsing(&root);
    if parsed.is_none() && !is_git_directory(&root) {
        return None;
    }
    if let Some(parsed) = parsed.as_ref().filter(|parsed| parsed.git_dirs.is_empty()) {
        return Some(parsed.clone().into_surface());
    }
    let with_git = reader.read_with_git(&root);
    let Some(mut parsed) = parsed else { return with_git.map(reading::Reading::into_surface) };
    if let Some(with_git) = with_git {
        join::join(&mut parsed, with_git, &|path| reader.identity(path));
    }
    Some(parsed.into_surface())
}
