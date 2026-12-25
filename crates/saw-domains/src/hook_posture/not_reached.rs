//! Names the repositories saw knows of that its hooks do not reach, with the command or setting that
//! lets them in.

use std::cell::OnceCell;
use std::path::{Path, PathBuf};

use saw_git::hook_folders::{repository_hooks_folder, repository_redirects_hooks, repository_turns_off};
use saw_git::hook_scripts::{is_saws_hook_file, EVENTS};
use saw_git::hook_settings::{hooks_path_git_uses, settings_hook_state, HooksPathSetting};
use saw_platform::files::same_place;
use saw_platform::sandbox::paths::expand_user_path;

use super::account::HookAccount;
use super::{problem, Problem};

/// The code of the problem naming a repository saw's hooks do not reach.
pub const NOT_REACHED: &str = "hooks-do-not-reach";

/// Why saw's hooks do not reach a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotReached {
    /// A git older than 2.54 runs the repository's hooks from a folder its own settings name.
    OlderGitRunsItsOwnHooksFolder,
    /// The repository's own settings turn off these settings of saw's hooks.
    TurnedOffInItsSettings(Vec<String>),
}

/// Decide why saw's hooks do not reach a repository, none when they reach it.
pub fn why_not_reached(git_runs_settings_hooks: bool, runs_its_own_hooks_folder: bool, turned_off_here: Vec<String>) -> Option<NotReached> {
    if !runs_its_own_hooks_folder {
        return None;
    }
    if !git_runs_settings_hooks {
        return Some(NotReached::OlderGitRunsItsOwnHooksFolder);
    }
    (!turned_off_here.is_empty()).then_some(NotReached::TurnedOffInItsSettings(turned_off_here))
}

/// List the repositories named and those saw's hooks have scanned that saw's hooks do not reach, each
/// once, with why.
pub fn repositories_not_reached(account: &HookAccount<'_>, named: &[PathBuf], git_runs_settings_hooks: bool) -> Vec<(PathBuf, NotReached)> {
    let home = account.environment.home();
    let shared_hooks_folder = match hooks_path_git_uses(account.git, account.environment) {
        HooksPathSetting::Set(folder) if !folder.is_empty() => Some(expand_user_path(Path::new(&folder), &home)),
        _ => None,
    };
    let off_for_everyone = OnceCell::new();
    let mut known: Vec<PathBuf> = Vec::new();
    for repository in named.iter().cloned().chain(account.seeded_repositories()) {
        if !known.iter().any(|seen| same_place(seen, &repository)) {
            known.push(repository);
        }
    }
    known
        .into_iter()
        .filter_map(|repository| {
            let its_own = runs_a_hooks_folder_without_saws(account, &repository, shared_hooks_folder.as_deref());
            let turned_off = if its_own && git_runs_settings_hooks {
                settings_turned_off_here(account, &repository, off_for_everyone.get_or_init(|| events_turned_off_for_everyone(account)))
            } else {
                Vec::new()
            };
            why_not_reached(git_runs_settings_hooks, its_own, turned_off).map(|why| (repository, why))
        })
        .collect()
}

/// Give one problem for each repository saw's hooks do not reach, with the command or setting that
/// lets them in.
pub fn not_reached_problems(account: &HookAccount<'_>, named: &[PathBuf], git_runs_settings_hooks: bool) -> Vec<Problem> {
    repositories_not_reached(account, named, git_runs_settings_hooks)
        .into_iter()
        .map(|(repository, why)| {
            let shown = account.shown(&repository);
            match why {
                NotReached::OlderGitRunsItsOwnHooksFolder => {
                    let message = format!("saw's hooks do not reach {shown}: it runs its own hooks folder. Update git to 2.54 or later, or run `saw govern install`.");
                    problem(NOT_REACHED, message, "saw govern install")
                }
                NotReached::TurnedOffInItsSettings(settings) => {
                    let remove = if settings.len() == 1 { "Remove that setting." } else { "Remove those settings." };
                    problem(NOT_REACHED, format!("saw's hooks do not reach {shown}: its own settings set {} to false. {remove}", settings.join(", ")), "")
                }
            }
        })
        .collect()
}

/// Tell whether a repository's own settings name the folder git runs its hooks from, and that folder
/// holds none of saw's hooks.
fn runs_a_hooks_folder_without_saws(account: &HookAccount<'_>, repository: &Path, shared_hooks_folder: Option<&Path>) -> bool {
    if !repository_redirects_hooks(account.git, repository) {
        return false;
    }
    let Some(folder) = repository_hooks_folder(account.git, repository, &account.environment.home()) else { return false };
    if shared_hooks_folder.is_some_and(|shared| same_place(&folder, shared)) {
        return false;
    }
    !EVENTS.iter().any(|event| is_saws_hook_file(&folder.join(event)))
}

/// List the settings of saw's hooks a repository's settings turn off, leaving those of the events
/// turned off for every repository.
fn settings_turned_off_here(account: &HookAccount<'_>, repository: &Path, off_for_everyone: &[&str]) -> Vec<String> {
    EVENTS
        .iter()
        .filter(|event| !off_for_everyone.contains(*event))
        .map(|event| format!("hook.saw-{event}.enabled"))
        .filter(|setting| repository_turns_off(account.git, repository, setting))
        .collect()
}

/// List the events the operator's settings turn saw's settings hook off for.
fn events_turned_off_for_everyone(account: &HookAccount<'_>) -> Vec<&'static str> {
    EVENTS.iter().copied().filter(|event| settings_hook_state(account.git, event).is_some_and(|state| state.enabled.as_deref() == Some("false"))).collect()
}
