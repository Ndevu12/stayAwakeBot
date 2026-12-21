//! The settings files git names for a repository's views and for its submodules.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use saw_git::exec_surface::places::{Identity, file_identity};
use saw_git::exec_surface::{ConfiguredCommand, ExecSurface, list_config_file, repository_settings, repository_views};
use saw_git::{Git, Pass};
use saw_platform::sandbox::paths::real_path;

/// The settings files git reads for a repository's views, those its submodules read, where git runs
/// for each view, and each scanned settings file's identity from before any change.
pub(super) struct ReadByGit {
    pub repository: Vec<PathBuf>,
    pub repository_ids: Vec<Identity>,
    pub submodules: Vec<Identity>,
    pub places: Vec<PathBuf>,
    before_changes: HashMap<PathBuf, Identity>,
}

impl ReadByGit {
    /// Name a settings file by its identity from before any change.
    pub fn identity_of(&self, path: &Path) -> Identity {
        self.before_changes.get(path).cloned().unwrap_or_else(|| file_identity(path))
    }
}

/// Which repository a settings entry belongs to, for telling same-named hooks apart.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum RepositoryName {
    ThisRepository,
    File(Identity),
}

/// Name the repository a settings entry belongs to: one name for every file of this repository, the entry's file for any other.
pub(super) fn repository_of(entry: &ConfiguredCommand, read_by_git: Option<&ReadByGit>) -> RepositoryName {
    let Some(read_by_git) = read_by_git else { return RepositoryName::File(file_identity(&entry.source)) };
    let source = read_by_git.identity_of(&entry.source);
    if read_by_git.repository_ids.contains(&source) { RepositoryName::ThisRepository } else { RepositoryName::File(source) }
}

/// Ask git which settings files it reads for every view of a checkout's repository and for each submodule, or None.
pub(super) fn read_by_git(git: &Git, pass: Option<&Pass>, root: &Path, surface: &ExecSurface) -> Option<ReadByGit> {
    let places = repository_views(git, pass, root);
    let repository = files_git_reads(git, pass, &places);
    let submodules = files_git_reads(git, pass, &submodule_places(surface));
    let (repository, submodules) = (repository?, submodules?);
    let before_changes = surface.commands.iter().map(|command| (command.source.clone(), file_identity(&command.source))).collect();
    Some(ReadByGit {
        repository_ids: repository.iter().map(|file| file_identity(file)).collect(),
        submodules: submodules.iter().map(|file| file_identity(file)).collect(),
        repository,
        places,
        before_changes,
    })
}

/// List where git runs for each submodule the surface read: its working tree, or its git folder when it has none.
fn submodule_places(surface: &ExecSurface) -> Vec<PathBuf> {
    let own: Vec<Identity> = [&surface.git_dir, &surface.common_dir].into_iter().flatten().map(|folder| file_identity(folder)).collect();
    surface
        .git_dirs
        .iter()
        .filter(|git_dir| !own.contains(&file_identity(git_dir)))
        .map(|git_dir| surface.work_trees.iter().rev().find(|(listed, _)| listed == git_dir).map_or_else(|| git_dir.clone(), |(_, tree)| tree.clone()))
        .collect()
}

/// Ask git which settings files it reads at each place in the repository's own scopes, each once, or None.
fn files_git_reads(git: &Git, pass: Option<&Pass>, places: &[PathBuf]) -> Option<Vec<PathBuf>> {
    let mut seen: Vec<Identity> = Vec::new();
    let mut found = Vec::new();
    for place in places {
        for path in repository_settings(git, pass, place)?.files {
            let identity = file_identity(&path);
            if !seen.contains(&identity) {
                seen.push(identity);
                found.push(path);
            }
        }
    }
    Some(found)
}

/// One key and value of a settings file, with the file's real path.
pub(super) struct SettingsEntry {
    pub key: String,
    pub value: Option<String>,
    pub source: PathBuf,
}

/// Read the entries of settings files, each on its own without its includes: the entries in order and the files that could not be read.
pub(super) fn entries_in(git: &Git, files: &[PathBuf]) -> (Vec<SettingsEntry>, Vec<PathBuf>) {
    let (mut entries, mut unreadable) = (Vec::new(), Vec::new());
    for config in files {
        match list_config_file(git, config) {
            Ok(pairs) => {
                let source = real_path(config);
                entries.extend(pairs.into_iter().map(|(key, value)| SettingsEntry { key, value, source: source.clone() }));
            }
            Err(_) => unreadable.push(config.clone()),
        }
    }
    (entries, unreadable)
}
