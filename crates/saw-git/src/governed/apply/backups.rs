//! Keeps what the folder holds at the paths a write changes, to put back if the write fails.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::write::{self, AtALink, Mode};

use super::unchanged::in_the_folder;
use crate::attributes::regular_file;

/// What one path held: a link's target, a file's bytes and mode, or nothing.
enum Saved {
    Link(PathBuf),
    File(Vec<u8>, u32),
    Nothing,
}

/// The saved paths of one write.
pub(super) struct Backups {
    top: PathBuf,
    saved: Vec<(Vec<u8>, Saved)>,
}

impl Backups {
    /// Save what each path holds, leaving a folder unsaved. None when one could not be read or named.
    pub(super) fn take(top: &Path, paths: &[&[u8]]) -> Option<Backups> {
        let mut saved = Vec::new();
        for rel in paths {
            let path = in_the_folder(top, rel)?;
            match fs::symlink_metadata(&path) {
                Ok(found) if found.file_type().is_symlink() => saved.push((rel.to_vec(), Saved::Link(fs::read_link(&path).ok()?))),
                Ok(found) if found.is_file() => saved.push((rel.to_vec(), Saved::File(regular_file(&path, found.len())?, mode_of(&found)))),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => saved.push((rel.to_vec(), Saved::Nothing)),
                Err(_) => return None,
            }
        }
        Some(Backups { top: top.to_path_buf(), saved })
    }

    /// Write every saved path back to what it held. Tells whether each one was.
    pub(super) fn put_back(&self) -> bool {
        let mut whole = true;
        for (rel, saved) in &self.saved {
            let Some(path) = in_the_folder(&self.top, rel) else { whole = false; continue };
            if !holds(&path, saved) && put(&path, saved).is_err() {
                whole = false;
            }
        }
        whole
    }
}

fn put(path: &Path, saved: &Saved) -> std::io::Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|found| !found.is_dir()) {
        write::remove_file(path)?;
    }
    if matches!(saved, Saved::Nothing) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        write::make_folder(parent, None)?;
    }
    match saved {
        Saved::Link(target) => make_link(target, path),
        Saved::File(data, mode) => write::replace(path, data, Mode::Set(mode & 0o7777), AtALink::Refuse).map_err(std::io::Error::from),
        Saved::Nothing => Ok(()),
    }
}

/// Tell whether a path still holds what was saved for it.
fn holds(path: &Path, saved: &Saved) -> bool {
    let found = fs::symlink_metadata(path);
    match saved {
        Saved::Nothing => found.is_err(),
        Saved::Link(target) => found.is_ok_and(|found| found.file_type().is_symlink()) && fs::read_link(path).is_ok_and(|now| &now == target),
        Saved::File(data, mode) => found.is_ok_and(|found| !found.file_type().is_symlink() && mode_of(&found) == *mode && regular_file(path, found.len()).as_ref() == Some(data)),
    }
}

#[cfg(unix)]
fn mode_of(found: &fs::Metadata) -> u32 {
    std::os::unix::fs::MetadataExt::mode(found)
}

#[cfg(not(unix))]
fn mode_of(_found: &fs::Metadata) -> u32 {
    0
}

#[cfg(unix)]
fn make_link(target: &Path, path: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, path)
}

#[cfg(windows)]
fn make_link(target: &Path, path: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_file(target, path)
}
