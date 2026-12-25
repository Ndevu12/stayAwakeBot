//! Gives repositories that already exist saw's hooks, remembers them, and keeps every repository
//! saw's hooks have run in current.

use std::path::PathBuf;

use saw_engine::planner::LocalPlanner;
use saw_engine::policy::ScanOptions;
use saw_git::hook_folders::{repository_hooks_folder, repository_redirects_hooks};
use saw_platform::files::{glob, path_of_text, path_of_value, path_value, same_place};
use saw_platform::sandbox::paths::{expand_user_path, real_path, tidy};
use saw_platform::sandbox::write::{AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;

use super::outcome::{Action, HOOKS_FOLDER_UNKNOWN, LEFT, NOT_PUT_IN_PLACE, RECORD_NOT_WRITTEN, RUNS_FROM_ELSEWHERE, SAVED_COPY_IN_THE_WAY, UNREAD, UNVERIFIED};
use super::record::WrittenFolders;
use super::repair::{repair_repository, PutBack};
use super::settle::{settle, Stopped};
use super::{records, Installing};
use crate::hook_posture::HookAccount;
use saw_platform::files::presence::anything_at;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The repositories some paths or globs name, each once, with the patterns that name nothing on disk
/// and those that name no repository.
pub struct Named {
    pub roots: Vec<PathBuf>,
    pub missing: Vec<SurrogateText>,
    pub empty: Vec<SurrogateText>,
}

/// Find the repositories each path or glob names, the way `saw scan` finds them.
pub fn repositories_named_by(account: &HookAccount<'_>, patterns: &[SurrogateText]) -> Named {
    let home = account.environment.home();
    let planner = LocalPlanner::new(account.git, None, home.clone(), &ScanOptions::default());
    let mut named = Named { roots: Vec::new(), missing: Vec::new(), empty: Vec::new() };
    for pattern in patterns {
        let mut found: Vec<PathBuf> = Vec::new();
        let targets = planner.resolve_local_targets(std::slice::from_ref(pattern)).map(|plan| plan.targets).unwrap_or_default();
        for target in targets {
            if anything_at(&target.root.join(".git")) && !found.iter().any(|root| same_place(root, &target.root)) {
                found.push(target.root);
            }
        }
        if found.is_empty() {
            let place = tidy(expand_user_path(&path_of_text(pattern).unwrap_or_default(), &home));
            let on_disk = anything_at(&place) || !glob(&place).is_empty();
            if on_disk { &mut named.empty } else { &mut named.missing }.push(pattern.clone());
        }
        for root in found {
            if !named.roots.iter().any(|known| same_place(known, &root)) {
                named.roots.push(root);
            }
        }
    }
    named
}

/// Give repositories that already exist saw's hooks, extending the hooks folders handled. Gives what
/// was done in each.
pub fn seed_repositories(context: &Installing<'_>, roots: &[PathBuf], handled: &mut Vec<PathBuf>, written: &mut WrittenFolders) -> Vec<Action> {
    let account = context.account;
    let mut actions = Vec::new();
    let mut given = Vec::new();
    let mut refused: Vec<(PathBuf, &'static str)> = Vec::new();
    for root in roots {
        let Some(hooks) = repository_hooks_folder(account.git, root, &account.environment.home()) else {
            actions.push(Action::new(UNREAD, root, HOOKS_FOLDER_UNKNOWN).in_repository(root));
            continue;
        };
        if repository_redirects_hooks(account.git, root) {
            actions.push(Action::new(LEFT, root, RUNS_FROM_ELSEWHERE).in_repository(root));
            continue;
        }
        let shared = real_path(&hooks);
        if handled.iter().any(|done| same_place(&hooks, done)) {
            if let Some((_, why)) = refused.iter().find(|(folder, _)| *folder == shared) {
                actions.push(Action::new(UNVERIFIED, root, why).in_repository(root));
            }
            continue;
        }
        handled.push(hooks.clone());
        match settle(context, &hooks, false, Some(written)) {
            Ok(settled) => {
                if settled.iter().any(|action| action.state == UNVERIFIED) {
                    refused.push((shared, NOT_PUT_IN_PLACE));
                }
                actions.extend(settled.into_iter().map(|action| action.in_repository(root)));
            }
            Err(Stopped::SavedCopyInTheWay(_)) => {
                refused.push((shared, SAVED_COPY_IN_THE_WAY));
                actions.push(Action::new(UNVERIFIED, root, SAVED_COPY_IN_THE_WAY).in_repository(root));
                continue;
            }
            Err(_) => {
                refused.push((shared, NOT_PUT_IN_PLACE));
                actions.push(Action::new(UNVERIFIED, root, NOT_PUT_IN_PLACE).in_repository(root));
            }
        }
        given.push(root.clone());
    }
    if !(remember_repositories(context, &given) && written.recorded) {
        actions.push(Action::new(UNVERIFIED, &context.scan_cache(), RECORD_NOT_WRITTEN));
    }
    actions
}

/// Add repositories saw's hooks were given to the list saw keeps current, keeping what is
/// remembered about each. Tells whether they were recorded.
fn remember_repositories(context: &Installing<'_>, roots: &[PathBuf]) -> bool {
    if roots.is_empty() {
        return true;
    }
    let cache = context.scan_cache();
    if anything_at(&cache) && std::fs::File::open(&cache).is_err() {
        return false;
    }
    let folder = context.records_folder();
    let records = records(&folder, context.account);
    let loaded = records.read_text(&cache).ok().and_then(|text| loads(&text).ok()).filter(|data| data.as_map().is_some());
    let mut entries: Vec<(Value, Value)> = loaded.and_then(|data| data.as_map().map(|map| map.iter().collect())).unwrap_or_default();
    for root in roots {
        let repository = real_path(root);
        if !entries.iter().any(|(known, _)| path_of_value(known).as_deref() == Some(repository.as_path())) {
            entries.push((path_value(&repository), Value::Text(String::new())));
        }
    }
    let Some(text) = dumps(&Value::map(entries)) else { return false };
    records.replace(&cache, text.as_bytes(), Mode::AsAPlainWrite, AtALink::FollowTrusted).is_ok()
}

/// Bring every repository saw's hooks have run in up to the full, current set, extending the hooks
/// folders handled. Gives what was done.
pub fn keep_seeded_current(context: &Installing<'_>, handled: &mut Vec<PathBuf>) -> Vec<Action> {
    let account = context.account;
    let mut actions = Vec::new();
    for repo in account.seeded_repositories() {
        let Some(hooks) = repository_hooks_folder(account.git, &repo, &account.environment.home()) else {
            actions.push(Action::new(UNREAD, &repo, HOOKS_FOLDER_UNKNOWN).in_repository(&repo));
            continue;
        };
        if handled.iter().any(|done| same_place(&hooks, done)) {
            continue;
        }
        handled.push(hooks.clone());
        if repository_redirects_hooks(account.git, &repo) {
            actions.push(Action::new(LEFT, &repo, RUNS_FROM_ELSEWHERE).in_repository(&repo));
            continue;
        }
        match repair_repository(context, &hooks, PutBack::EveryHook) {
            Ok(repaired) => actions.extend(repaired.into_iter().map(|action| action.in_repository(&repo))),
            Err(_) => actions.push(Action::new(UNVERIFIED, &repo, NOT_PUT_IN_PLACE).in_repository(&repo)),
        }
    }
    actions
}
