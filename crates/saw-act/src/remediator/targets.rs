//! Names the paths, repositories and branches a local run acts on, and how each is labelled.

use std::path::{Path, PathBuf};

use saw_platform::sandbox::paths::expand_user;

/// The named paths that are not on disk, globs left out.
pub fn named_but_absent(paths: &[String], home: &Path) -> Vec<String> {
    let mut absent: Vec<String> =
        paths.iter().filter(|path| !path.contains(['*', '?', '[']) && !expand_user(path, home).exists()).cloned().collect();
    absent.sort();
    absent
}

/// The folders a local run looks in: those named, else the enclosing repository, else what a bare run sweeps.
pub fn local_patterns(paths: &[String], sweep: bool, enclosing: impl FnOnce() -> PathBuf, bare_run_targets: impl FnOnce() -> Vec<String>) -> Vec<String> {
    if !paths.is_empty() {
        return paths.to_vec();
    }
    if !sweep {
        return vec![enclosing().to_string_lossy().into_owned()];
    }
    bare_run_targets()
}

/// A repository's path written with the home folder as `~`.
pub fn shown_from_home(repo: &Path, home: &Path) -> String {
    repo.to_string_lossy().replace(&*home.to_string_lossy(), "~")
}

/// The board's detail for one repository: the outcome without the label it starts with.
pub fn board_detail(label: &str, text: &str) -> String {
    match text.strip_prefix(label) {
        Some(rest) => {
            let detail = rest.trim_start_matches([':', ' ']).trim();
            if detail.is_empty() { text.to_string() } else { detail.to_string() }
        }
        None => text.to_string(),
    }
}

/// A repository's label, with the base it is fixed against when one was named.
pub fn item_label(display: &str, base: Option<&str>) -> String {
    match base {
        None => display.to_string(),
        Some(base) => format!("{display}@{base}"),
    }
}

/// One base per requested branch, or the repository default, and the names that exist neither locally nor on origin.
pub fn bases_for(branches: &[String], exists: impl Fn(&str) -> bool) -> (Vec<Option<String>>, Vec<String>) {
    if branches.is_empty() {
        return (vec![None], Vec::new());
    }
    let missing: Vec<String> =
        branches.iter().filter(|name| !(exists(&format!("refs/heads/{name}")) || exists(&format!("refs/remotes/origin/{name}")))).cloned().collect();
    (branches.iter().filter(|name| !missing.contains(name)).cloned().map(Some).collect(), missing)
}
