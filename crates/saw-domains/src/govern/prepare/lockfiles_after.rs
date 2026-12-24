//! The lockfiles the folder holds once an update is in, by name, and the manifests whose lockfile the
//! update removes.

use std::path::{Path, PathBuf};

use saw_detect::dependencies::resolvers::{is_a_lockfile, is_covered_by};
use saw_detect::matchers::FilePath;
use saw_git::Git;
use saw_git::governed::written::{file_entries, native};
use saw_platform::files::path_text;

/// An update in the repository that records it: the commit or tree the folder holds once it is in,
/// and the files it removes.
pub struct Update<'a> {
    pub root: &'a Path,
    pub tree: &'a str,
    pub removed: Vec<Vec<u8>>,
}

/// The lockfiles the folder holds once an update is in, and the manifests whose lockfile it removes.
#[derive(Default)]
pub struct LockfilesAfter {
    pub held: Vec<PathBuf>,
    pub manifests_of_removed: Vec<Vec<u8>>,
}

impl LockfilesAfter {
    /// Read them from the names the update's tree records, none when git could not list it.
    pub fn of(git: &Git, update: &Update<'_>) -> LockfilesAfter {
        let recorded = file_entries(git, update.root, update.tree).unwrap_or_default();
        let files: Vec<(&Vec<u8>, FilePath)> = recorded.keys().filter_map(|name| Some((name, named(name)?))).collect();
        let removed: Vec<FilePath> = update.removed.iter().filter_map(|name| named(name)).filter(is_a_lockfile).collect();
        LockfilesAfter {
            held: files.iter().filter(|(_, path)| is_a_lockfile(path)).filter_map(|(name, _)| native(name)).collect(),
            manifests_of_removed: files.iter().filter(|(_, path)| is_covered_by(path, &removed)).map(|(name, _)| name.to_vec()).collect(),
        }
    }
}

/// List the files one commit records and another does not, none when git could not list both.
pub fn removed_between(git: &Git, root: &Path, before: &str, after: &str) -> Vec<Vec<u8>> {
    let (Some(before), Some(after)) = (file_entries(git, root, before), file_entries(git, root, after)) else { return Vec::new() };
    before.into_keys().filter(|name| !after.contains_key(name)).collect()
}

/// Name a file git records the way a scan names it, None for a name this system cannot spell.
fn named(name: &[u8]) -> Option<FilePath> {
    native(name).map(|path| FilePath::new(path_text(&path)))
}
