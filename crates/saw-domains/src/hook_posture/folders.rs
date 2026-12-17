//! Finds the hooks folders git runs saw's hooks from on this account, and the files in them that are
//! not what saw installs.

use std::path::{Path, PathBuf};

use saw_git::hook_folders::{repository_hooks_folder, repository_redirects_hooks};
use saw_git::hook_scripts::{verdict, HookVerdict, EVENTS};
use saw_platform::files::same_place;
use saw_platform::sandbox::paths::expand_user_path;

use super::account::HookAccount;

/// A hooks folder, with the repository its hooks run in, or None for a template or a folder git runs
/// every repository's hooks from.
pub type HooksFolder = (PathBuf, Option<PathBuf>);

/// List every distinct hooks folder git runs on this account through a template saw manages or the
/// operator set, and each scanned repository's.
pub fn hook_folders(account: &HookAccount<'_>) -> Vec<HooksFolder> {
    let mut folders: Vec<HooksFolder> = vec![(account.saws_hooks_folder(), None)];
    let home = account.environment.home();
    let mut candidates: Vec<HooksFolder> = account.configured_template().map(|folder| (expand_user_path(&folder, &home).join("hooks"), None)).into_iter().collect();
    candidates.extend(account.installed_hooks_folders().into_iter().map(|folder| (folder, None)));
    for repository in account.seeded_repositories() {
        if let Some(found) = repository_hooks_folder(account.git, &repository, &home) {
            candidates.push((found, Some(repository)));
        }
    }
    for (candidate, repository) in candidates {
        if !folders.iter().any(|(folder, _)| same_place(&candidate, folder)) {
            folders.push((candidate, repository));
        }
    }
    folders
}

/// Add the hooks folder of the repository the command runs in, when there is one, to the folders found.
pub fn hooks_folders_to_check(account: &HookAccount<'_>, here: Option<&Path>, tracked: &[HooksFolder]) -> Vec<HooksFolder> {
    let mut folders = tracked.to_vec();
    let Some(here) = here else { return folders };
    let Some(found) = repository_hooks_folder(account.git, here, &account.environment.home()) else { return folders };
    if let Some(at) = folders.iter().position(|(folder, _)| same_place(&found, folder)) {
        let repository = folders[at].1.clone().or_else(|| Some(here.to_path_buf()));
        folders[at].1 = repository;
        return folders;
    }
    folders.push((found, Some(here.to_path_buf())));
    folders
}

/// List every file in the folders that saw should have installed and did not: altered hooks, anything
/// but saw's hook in saw's own folder, and a hook gone from it or from a scanned repository.
pub fn altered_hooks(account: &HookAccount<'_>, folders: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let recorded = account.recorded.is_some();
    let (saw, config) = account.expected();
    let own_folder = account.saws_hooks_folder();
    for folder in folders {
        if !folder.is_dir() {
            continue;
        }
        let Ok(listing) = std::fs::read_dir(folder) else { continue };
        let mut children: Vec<PathBuf> = listing.filter_map(|entry| entry.ok().map(|entry| entry.path())).collect();
        children.sort();
        let own = same_place(folder, &own_folder);
        if own && recorded {
            found.extend(missing_hooks(folder));
        }
        for child in children {
            let state = verdict(&child, &saw, config.as_deref());
            let not_saws = !matches!(state, HookVerdict::Pristine | HookVerdict::Stale | HookVerdict::Outdated);
            if state == HookVerdict::Altered || (own && not_saws) || (own && state == HookVerdict::Stale && recorded) {
                found.push(child);
            }
        }
    }
    if recorded {
        found.extend(missing_from_scanned_repositories(account));
    }
    found
}

fn missing_from_scanned_repositories(account: &HookAccount<'_>) -> Vec<PathBuf> {
    let home = account.environment.home();
    let mut templates = vec![account.saws_hooks_folder()];
    templates.extend(account.configured_template().map(|folder| folder.join("hooks")));
    let mut found = Vec::new();
    for repository in account.seeded_repositories() {
        let Some(folder) = repository_hooks_folder(account.git, &repository, &home) else { continue };
        if repository_redirects_hooks(account.git, &repository) || templates.iter().any(|template| same_place(&folder, template)) {
            continue;
        }
        found.extend(missing_hooks(&folder));
    }
    found
}

fn missing_hooks(folder: &Path) -> Vec<PathBuf> {
    EVENTS.iter().map(|event| folder.join(event)).filter(|path| std::fs::symlink_metadata(path).is_err()).collect()
}
