//! Places a link that runs a program: a symbolic link on Unix, a file symbolic link on Windows.

use std::io;
use std::path::Path;

/// Put a link at a path that runs a program.
#[cfg(unix)]
pub fn place_link(program: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(program, link)
}

/// Put a link at a path that runs a program.
#[cfg(windows)]
pub fn place_link(program: &Path, link: &Path) -> io::Result<()> {
    std::os::windows::fs::symlink_file(program, link)
}
