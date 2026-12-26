//! Places of the operating system that only its administrator changes, which saw's git uses in place of a folder of its own.

use std::path::PathBuf;

#[cfg(not(windows))]
const A_FILE: &str = "/dev/null";
#[cfg(not(windows))]
const A_FOLDER: &str = "/dev";

/// Name a hooks folder no hook can lie in: the path of a file.
#[cfg(not(windows))]
pub fn no_hooks_place() -> PathBuf {
    PathBuf::from(A_FILE)
}

/// Name a hooks folder no hook can lie in: the path of a file.
#[cfg(windows)]
pub fn no_hooks_place() -> PathBuf {
    outside_every_repository().join("System32").join("ntdll.dll")
}

/// Name a folder to run git from outside every repository.
#[cfg(not(windows))]
pub fn outside_every_repository() -> PathBuf {
    PathBuf::from(A_FOLDER)
}

/// Name a folder to run git from outside every repository.
#[cfg(windows)]
pub fn outside_every_repository() -> PathBuf {
    PathBuf::from(saw_platform::system_programs::windows_system_root())
}
