//! Finds the `openssl` saw signs with.

use std::path::{Path, PathBuf};

use crate::env::Environment;
use crate::programs::on_path::{find_program, runnable_file, DEFAULT_PATHEXT, PATHEXT};
use crate::search_paths::{search_folder, variable, PATH};
use crate::system_programs::{system_install_folders, system_program};

const SYSTEM_PLACES: &[&str] = &["/usr/bin/openssl", "/bin/openssl"];
const PLATFORM_FOLDERS: &[&str] = &["mingw64", "clangarm64", "mingw32"];
const BUNDLED_PLACES: &[&[&str]] =
    &[&["mingw64", "bin", "openssl.exe"], &["clangarm64", "bin", "openssl.exe"], &["mingw32", "bin", "openssl.exe"], &["usr", "bin", "openssl.exe"]];

/// Find the `openssl` saw may run. Takes saw's environment and its git. Returns where it is.
pub fn find_openssl(env: &Environment, git: Option<&Path>) -> Option<PathBuf> {
    if !cfg!(windows) {
        return system_program(SYSTEM_PLACES);
    }
    let bundled = git.and_then(resolved).and_then(|git| bundled_with_git_for_windows(&git, &runnable_file)).and_then(|found| resolved(&found));
    let variables = env.variables();
    let path = variable(variables, PATH).unwrap_or_default();
    let pathext = variable(variables, PATHEXT).unwrap_or(DEFAULT_PATHEXT);
    let runnable = |candidate: &str| runnable_file(Path::new(candidate));
    bundled.or_else(|| on_path_in_system_folders(path, pathext, true, &system_install_folders(), &runnable))
}

/// Find `openssl` on a PATH where it resolves into one of the system folders. Takes the PATH, PATHEXT,
/// whether the rules are Windows', the folders and the test for a runnable file. Returns where it is.
pub fn on_path_in_system_folders(path: &str, pathext: &str, windows: bool, folders: &[PathBuf], runnable: &dyn Fn(&str) -> bool) -> Option<PathBuf> {
    let folders: Vec<PathBuf> = folders.iter().filter_map(|folder| std::fs::canonicalize(folder).ok()).collect();
    let separator = if windows { ';' } else { ':' };
    path.split(separator)
        .filter_map(|entry| search_folder(entry, windows))
        .filter_map(|folder| find_program("openssl", folder, windows, pathext, runnable))
        .filter_map(|found| std::fs::canonicalize(found).ok())
        .find(|found| folders.iter().any(|folder| found.starts_with(folder)))
        .map(|found| plain(&found))
}

/// Return where a path leads, written without a verbatim prefix. Takes the path.
pub fn resolved(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok().map(|found| plain(&found))
}

fn plain(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => path.to_path_buf(),
    }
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
