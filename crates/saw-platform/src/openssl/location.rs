//! Finds the `openssl` saw signs with: the one on PATH, else the one Git for Windows ships.

use std::path::{Path, PathBuf};

use crate::env::Environment;
use crate::programs::on_path::{program_on_path, runnable_file};

const PLATFORM_FOLDERS: &[&str] = &["mingw64", "clangarm64", "mingw32"];
const BUNDLED_PLACES: &[&[&str]] =
    &[&["mingw64", "bin", "openssl.exe"], &["clangarm64", "bin", "openssl.exe"], &["mingw32", "bin", "openssl.exe"], &["usr", "bin", "openssl.exe"]];

/// Find `openssl`. Takes saw's environment and the git saw runs, if any. Returns its path, or none.
pub fn find_openssl(env: &Environment, git: Option<&Path>) -> Option<PathBuf> {
    let bundled = || git.filter(|_| cfg!(windows)).and_then(|git| bundled_with_git_for_windows(git, &runnable_file));
    program_on_path("openssl", env).or_else(bundled)
}

/// Find the `openssl` a Git for Windows install ships. Takes its git program and the test for a
/// runnable file. Returns the path, or none.
pub fn bundled_with_git_for_windows(git: &Path, runnable: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
    let folder = git.parent()?;
    let above = folder.parent()?;
    let lowered = |path: &Path| path.file_name().and_then(|name| name.to_str()).map(str::to_ascii_lowercase);
    let root = match lowered(folder)?.as_str() {
        "cmd" => above,
        "bin" if lowered(above).is_some_and(|name| PLATFORM_FOLDERS.contains(&name.as_str())) => above.parent()?,
        "bin" => above,
        _ => return None,
    };
    BUNDLED_PLACES.iter().map(|parts| parts.iter().fold(root.to_path_buf(), |path, part| path.join(part))).find(|candidate| runnable(candidate))
}
