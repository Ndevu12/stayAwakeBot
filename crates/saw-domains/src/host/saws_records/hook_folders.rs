//! The hooks folders git runs on this account through a template saw manages or an operator set, and
//! the repositories saw's hooks have scanned.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_engine::records::Records;
use saw_git::calls::{CONFIG_GLOBAL_TEMPLATE_DIR, REV_PARSE_GIT_PATH};
use saw_git::{Git, Request};
use saw_platform::env::Environment;
use saw_platform::files::exact_paths::normalised;
use saw_platform::files::{identity, path_text, Follow};
use saw_platform::sandbox::paths::{expand_user_path, real_path};
use saw_platform::sandbox::stores::Stores;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;

use super::installed_hooks_folders;

/// List every distinct hooks folder git runs here: saw's own, the global template's, each one saw
/// installed into and each seeded repository's, adding to `unread` a repository git cannot answer for.
pub fn hook_folders(env: &Environment, git: &Git, unread: &mut Vec<SurrogateText>) -> Vec<PathBuf> {
    let stores = Stores::new(env);
    let mut folders = vec![stores.hooks()];
    let mut candidates: Vec<PathBuf> = global_template_dir(env, git).map(|template| template.join("hooks")).into_iter().collect();
    candidates.extend(installed_hooks_folders(&stores.hook_install()));
    for repo in seeded_repositories(env, git) {
        match repository_hooks_dir(env, git, &repo) {
            Some(found) => candidates.push(found),
            None => unread.push(path_text(&repo)),
        }
    }
    for candidate in candidates {
        if !folders.iter().any(|folder| same_place(&candidate, folder)) {
            folders.push(candidate);
        }
    }
    folders
}

/// List the repositories saw's hooks have scanned, from the hooks' scan cache, sorted.
pub fn seeded_repositories(env: &Environment, git: &Git) -> Vec<PathBuf> {
    let stores = Stores::new(env);
    let folder = stores.records_folder();
    let Ok(text) = Records::new(&folder, git).read_text(&stores.hook_scan_cache()) else { return Vec::new() };
    let Ok(cache) = loads(&text) else { return Vec::new() };
    let Some(entries) = cache.as_map() else { return Vec::new() };
    let roots: BTreeSet<String> = entries.iter().filter_map(|(key, _)| key.as_text().map(str::to_string)).collect();
    roots
        .into_iter()
        .map(PathBuf::from)
        .filter(|root| root.is_absolute() && root.is_dir() && std::fs::symlink_metadata(root.join(".git")).is_ok())
        .collect()
}

/// Read git's global `init.templateDir` byte for byte, with the files it includes, expanded, or none
/// when unset: a name ending in a space or not in UTF-8 stays the folder git copies hooks from.
fn global_template_dir(env: &Environment, git: &Git) -> Option<PathBuf> {
    let done = git.run(&Request::new(None, CONFIG_GLOBAL_TEMPLATE_DIR.call())).ok().filter(|done| done.succeeded())?;
    let value = done.stdout.strip_suffix(b"\n").unwrap_or(&done.stdout);
    path_of(value).filter(|template| !template.as_os_str().is_empty()).map(|template| expand_user_path(&template, &env.home()))
}

/// Name a path from git's bytes, none on Windows for bytes that are not UTF-8.
#[cfg(unix)]
fn path_of(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
}

/// Name a path from git's bytes, none on Windows for bytes that are not UTF-8.
#[cfg(not(unix))]
fn path_of(bytes: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(bytes).ok().map(PathBuf::from)
}

/// Ask a repository where git runs its hooks from, or none when git cannot say.
fn repository_hooks_dir(env: &Environment, git: &Git, repo: &Path) -> Option<PathBuf> {
    let done = git.run(&Request::new(Some(repo), REV_PARSE_GIT_PATH.with(&["hooks"]))).ok().filter(|done| done.succeeded())?;
    let answer = String::from_utf8_lossy(&done.stdout).trim().to_string();
    if answer.is_empty() {
        return None;
    }
    let path = expand_user_path(Path::new(&answer), &env.home());
    Some(if path.is_absolute() { path } else { normalised(&repo.join(path)) })
}

/// Tell whether two paths name the same place: the same file when both exist, else the same
/// resolved path.
fn same_place(first: &Path, second: &Path) -> bool {
    if first.exists() && second.exists() {
        return match (identity(first, Follow::Links), identity(second, Follow::Links)) {
            (Ok(a), Ok(b)) => a == b,
            _ => first == second,
        };
    }
    real_path(first) == real_path(second)
}
