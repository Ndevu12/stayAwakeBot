//! Puts a symbolic link at a path.

use std::io;
use std::path::Path;

/// Put a link at a path, in place of a link that lies there.
pub fn put_link(target: &Path, at: &Path) -> io::Result<()> {
    if at.symlink_metadata().is_ok_and(|found| found.file_type().is_symlink()) {
        remove_link(at)?;
    }
    make_link(target, at)
}

#[cfg(unix)]
fn make_link(target: &Path, at: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, at)
}

#[cfg(windows)]
fn make_link(target: &Path, at: &Path) -> io::Result<()> {
    let names_folder = at.parent().map_or_else(|| target.to_path_buf(), |folder| folder.join(target)).is_dir();
    if names_folder { std::os::windows::fs::symlink_dir(target, at) } else { std::os::windows::fs::symlink_file(target, at) }
}

#[cfg(unix)]
fn remove_link(at: &Path) -> io::Result<()> {
    std::fs::remove_file(at)
}

#[cfg(windows)]
fn remove_link(at: &Path) -> io::Result<()> {
    std::fs::remove_file(at).or_else(|_| std::fs::remove_dir(at))
}
