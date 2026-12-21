//! Copies a path's original into the rollback store, links left alone.

use std::fs;
use std::io;
use std::path::{Component, Path};

use saw_platform::sandbox::paths::real_path;

/// Tell whether a copy can be put at a place in the rollback store without leaving it or following a link.
fn place_is_ready(rollback: &Path, place: &Path) -> bool {
    if place.is_symlink() || place.exists() {
        return false;
    }
    let Ok(inside) = place.strip_prefix(rollback) else { return false };
    if inside.as_os_str().is_empty() || inside.components().any(|part| part == Component::ParentDir) {
        return false;
    }
    let store = real_path(rollback);
    let resolved = real_path(place);
    if resolved == store || !resolved.starts_with(&store) {
        return false;
    }
    let mut folder = place.parent();
    while let Some(here) = folder {
        if here.is_symlink() {
            return false;
        }
        let here_resolved = real_path(here);
        if !here_resolved.starts_with(&store) {
            return false;
        }
        if here_resolved == store {
            return true;
        }
        folder = here.parent().filter(|above| !above.as_os_str().is_empty());
    }
    false
}

/// Copy a path's original into the rollback store, skipping a link, an absent path or an occupied place.
pub fn backup(root: &Path, relative: &str, rollback: Option<&Path>) -> io::Result<()> {
    let Some(rollback) = rollback else { return Ok(()) };
    let named = Path::new(relative);
    if named.is_absolute() || named.components().any(|part| part == Component::ParentDir) {
        return Ok(());
    }
    let source = root.join(relative);
    if !source.exists() || source.is_symlink() {
        return Ok(());
    }
    let place = rollback.join(relative);
    if !place_is_ready(rollback, &place) {
        return Ok(());
    }
    if let Some(parent) = place.parent() {
        fs::create_dir_all(parent)?;
    }
    if !place_is_ready(rollback, &place) {
        return Ok(());
    }
    if source.is_dir() { copy_tree(&source, &place) } else { copy_file(&source, &place) }
}

/// Copy a file with its permissions and modification time, as `shutil.copy2` does.
pub fn copy_file(source: &Path, place: &Path) -> io::Result<()> {
    let mut from = fs::File::open(source)?;
    let mut to = fs::File::create(place)?;
    io::copy(&mut from, &mut to)?;
    let found = from.metadata()?;
    to.set_modified(found.modified()?)?;
    fs::set_permissions(place, found.permissions())
}

/// Copy a folder, its links kept as links, as `shutil.copytree(symlinks=True)` does.
fn copy_tree(source: &Path, place: &Path) -> io::Result<()> {
    fs::create_dir(place)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let (from, to) = (entry.path(), place.join(entry.file_name()));
        if entry.file_type()?.is_symlink() {
            make_link(&fs::read_link(&from)?, &to)?;
        } else if from.is_dir() {
            copy_tree(&from, &to)?;
        } else {
            copy_file(&from, &to)?;
        }
    }
    fs::set_permissions(place, fs::metadata(source)?.permissions())
}

#[cfg(unix)]
fn make_link(target: &Path, place: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, place)
}

#[cfg(windows)]
fn make_link(target: &Path, place: &Path) -> io::Result<()> {
    std::os::windows::fs::symlink_file(target, place)
}
