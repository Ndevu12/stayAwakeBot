//! Finds the `openssl` saw signs with.

use std::path::{Path, PathBuf};

use crate::env::Environment;
use crate::programs::on_path::{find_program, runnable_file, DEFAULT_PATHEXT, PATHEXT};
use crate::files::presence::canonical_id;
use crate::search_paths::{search_folder, variable, SearchRules, PATH};

const SYSTEM_PLACES: &[&str] = &["/usr/bin/openssl", "/bin/openssl"];
const PLATFORM_FOLDERS: &[&str] = &["mingw64", "clangarm64", "mingw32"];
const BUNDLED_PLACES: &[&[&str]] =
    &[&["mingw64", "bin", "openssl.exe"], &["clangarm64", "bin", "openssl.exe"], &["mingw32", "bin", "openssl.exe"], &["usr", "bin", "openssl.exe"]];

/// Find `openssl`. Takes saw's environment, the git saw runs and the repositories saw reads.
/// Returns its path, or none.
pub fn find_openssl(env: &Environment, git: Option<&Path>, repositories: &[PathBuf]) -> Option<PathBuf> {
    if !cfg!(windows) {
        return crate::system_programs::system_program(SYSTEM_PLACES);
    }
    let variables = env.variables();
    let path = variable(variables, PATH).unwrap_or_default();
    let pathext = variable(variables, PATHEXT).unwrap_or(DEFAULT_PATHEXT);
    let bundled = git.and_then(|git| bundled_with_git_for_windows(git, &runnable_file));
    let runnable = |candidate: &str| runnable_file(Path::new(candidate));
    bundled.or_else(|| on_path_outside(path, pathext, &SearchRules::for_this_process(env), repositories, &runnable))
}

/// Find `openssl` on a PATH, skipping every folder that is not absolute, cannot be resolved, is the
/// working folder or in it, or is in a repository saw reads. Returns the path, or none.
pub fn on_path_outside(path: &str, pathext: &str, rules: &SearchRules, repositories: &[PathBuf], runnable: &dyn Fn(&str) -> bool) -> Option<PathBuf> {
    let separator = if rules.windows { ';' } else { ':' };
    let kept: Vec<&str> = path
        .split(separator)
        .filter(|entry| search_folder(entry, rules.windows).is_some_and(|folder| outside(Path::new(folder), rules, repositories)))
        .collect();
    find_program("openssl", &kept.join(&separator.to_string()), rules.windows, pathext, runnable).map(PathBuf::from)
}

/// Tell whether a folder resolves to a place outside the working folder and the repositories.
fn outside(folder: &Path, rules: &SearchRules, repositories: &[PathBuf]) -> bool {
    let Ok(resolved) = std::fs::canonicalize(folder) else { return false };
    if let Some(working) = rules.working_folder.as_deref() {
        let above_home = std::fs::canonicalize(&rules.home).is_ok_and(|home| inside(&home, working));
        if canonical_id(&resolved) == canonical_id(working) || (!above_home && inside(&resolved, working)) {
            return false;
        }
    }
    !repositories.iter().any(|repository| inside(&resolved, repository))
}

/// Tell whether a resolved path is a folder or inside it, by identity or by resolved name.
fn inside(resolved: &Path, folder: &Path) -> bool {
    let folder_id = canonical_id(folder);
    resolved.ancestors().any(|ancestor| canonical_id(ancestor) == folder_id) || std::fs::canonicalize(folder).is_ok_and(|folder| resolved.starts_with(folder))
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
