//! Whether scan-on-clone is in place on this account, and what would stop it: the posture
//! `saw hook status` reports.

pub mod account;
mod folders;
mod left_by_repair;
mod not_reached;
mod obstacles;

use std::path::{Path, PathBuf};

use saw_engine::policy::config_usable;
use saw_git::hook_scripts::{copies_that_cannot_run, is_saws_hook_file, EVENTS};
use saw_git::hook_settings::git_runs_settings_hooks;
use saw_platform::files::same_place;
use saw_platform::sandbox::paths::expand_user_path;

pub use account::HookAccount;
pub use folders::{hook_folders, hooks_folders_to_check, HooksFolder};
pub use left_by_repair::{template_hooks_folders, why_saw_does_not_write};
pub use not_reached::{not_reached_problems, repositories_not_reached, why_not_reached, NotReached, NOT_REACHED};
pub use obstacles::{settings_hooks_set, why_saws_hooks_may_not_run, Obstacle};

use folders::altered_hooks;
use left_by_repair::{folders_repair_does_not_write, left_by_repair, not_written, Reasons};

/// One problem the status report names, with the command that repairs it, empty for none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub code: String,
    pub message: String,
    pub repair: String,
}

/// Whether scan-on-clone is in place, and what would stop it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Posture {
    pub installed: bool,
    pub events: Vec<String>,
    pub via: Vec<String>,
    pub disabled_by_env: bool,
    pub problems: Vec<Problem>,
}

fn problem(code: &str, message: impl Into<String>, repair: &str) -> Problem {
    Problem { code: code.to_string(), message: message.into(), repair: repair.to_string() }
}

/// Read whether scan-on-clone is in place and what would stop it, counting the hooks of the
/// repository the command runs in when one is given and naming the repositories saw's hooks do not reach.
pub fn posture(account: &HookAccount<'_>, here: Option<&Path>, named_repositories: &[PathBuf]) -> Posture {
    let existing = account.configured_template();
    let hooks = existing.as_ref().map_or_else(|| account.saws_hooks_folder(), |folder| folder.join("hooks"));
    let events: Vec<String> = EVENTS.iter().filter(|event| is_saws_hook_file(&hooks.join(event))).map(|event| event.to_string()).collect();
    let installed = !events.is_empty();
    let mut via = Vec::new();
    if installed && existing.is_some() {
        via.push("template".to_string());
    }
    if installed && settings_hooks_set(account) {
        via.push("git-settings".to_string());
    }
    let mut problems = Vec::new();
    let runs_settings_hooks = git_runs_settings_hooks(account.git);
    if installed && !runs_settings_hooks {
        problems.push(problem("older-git", "update git to 2.54 or later so the repositories you already have are scanned too.", ""));
    }
    let recorded = account.recorded.as_ref();
    if installed && recorded.is_none() {
        let message = "saw has no record of what it installed here; run `saw hook install` once (with -c if you used one) so `saw hook repair` knows what to put back.";
        problems.push(problem("no-record", message, "saw hook install"));
    }
    let recorded_runs = !account.recorded_saw_is_gone();
    if !recorded_runs {
        let message = "the saw your hooks run is gone or cannot run. Run `saw hook repair` so clones are scanned again.";
        problems.push(problem("stale-binary-path", message, "saw hook repair"));
    }
    let tracked = hook_folders(account);
    let (fix, fix_in_words) = put_back_command(recorded.is_some());
    let mut reasons = Reasons::new();
    let dead: Vec<(PathBuf, String)> = hooks_folders_to_check(account, here, &tracked)
        .iter()
        .flat_map(|(folder, repository)| copies_that_cannot_run(folder, repository.as_deref(), account.environment))
        .collect();
    let dead_left = left_by_repair(account, &dead.iter().map(|(path, _)| path.clone()).collect::<Vec<_>>(), &mut reasons);
    let cannot_run = dead.iter().filter(|(path, saw)| !dead_left.contains(path) && (recorded_runs || recorded.is_none_or(|install| *saw != install.saw))).count();
    if cannot_run > 0 {
        problems.push(problem("hook-copy-cannot-run", format!("{cannot_run} of saw's hook file(s) call a saw that cannot run. Run {fix_in_words}."), fix));
    }
    if recorded.and_then(|install| install.config.as_deref()).is_some_and(|config| !config_usable(Path::new(config))) {
        let message = "the config your hooks scan with is gone, so clones are scanned without your allowlist. Run `saw hook install -c <your config>`.";
        problems.push(problem("config-gone", message, "saw hook install -c <your config>"));
    }
    let tracked_folders: Vec<PathBuf> = tracked.iter().map(|(folder, _)| folder.clone()).collect();
    let altered = altered_hooks(account, &tracked_folders);
    let altered_left = left_by_repair(account, &altered, &mut reasons);
    let altered_count = altered.iter().filter(|path| !altered_left.contains(path)).count();
    if altered_count > 0 {
        let message = format!("{altered_count} file(s) are not what saw installs, where saw's hooks run — see `saw audit`. {fix_in_words} puts them back.");
        problems.push(problem("altered-hooks", message, fix));
    }
    let obstacle = why_saws_hooks_may_not_run(account);
    let named = obstacle.as_ref().and_then(|obstacle| obstacle.folder.as_deref()).filter(|folder| !folder.is_empty());
    let named = named.map(|folder| expand_user_path(Path::new(folder), &account.environment.home()));
    let left = folders_repair_does_not_write(&dead_left, &altered_left);
    let folded = left.iter().find(|(folder, _, _)| named.as_ref().is_some_and(|named| same_place(folder, named))).cloned();
    let reason_of = |folder: &PathBuf| reasons.get(folder).copied().flatten().unwrap_or("");
    for entry in left.iter().filter(|entry| Some(*entry) != folded.as_ref()) {
        let (folder, count, changed) = entry;
        let place = format!("in {}", account.shown(folder));
        problems.push(problem("hooks-saw-does-not-rewrite", not_written(&place, *count, *changed, reason_of(folder), fix_in_words), ""));
    }
    if installed && existing.is_none() {
        problems.push(problem("clones-not-seeded", "new clones do not get saw's hooks. Run `saw hook install`.", "saw hook install"));
    }
    let disabled_by_env = account.environment.hook_disabled();
    if disabled_by_env {
        problems.push(problem("disabled-by-env", "SAW_HOOK_DISABLED is set — the hook is currently a no-op.", ""));
    }
    if let Some(obstacle) = obstacle {
        let also = folded.map_or_else(String::new, |(folder, count, changed)| format!(" {}", not_written("there", count, changed, reason_of(&folder), fix_in_words)));
        problems.push(problem(obstacle.code, obstacle.message + &also, &obstacle.repair));
    }
    if installed {
        let known: Vec<PathBuf> = here.map(Path::to_path_buf).into_iter().chain(named_repositories.iter().cloned()).collect();
        problems.extend(not_reached_problems(account, &known, runs_settings_hooks));
    }
    Posture { installed, events, via, disabled_by_env, problems }
}

/// Tell whether any file where git runs saw's hooks on this account is not what saw installs.
pub fn any_hook_altered(account: &HookAccount<'_>) -> bool {
    let folders: Vec<PathBuf> = hook_folders(account).into_iter().map(|(folder, _)| folder).collect();
    !altered_hooks(account, &folders).is_empty()
}

/// Name the command that puts saw's hooks back, and the words a sentence names it with.
fn put_back_command(recorded: bool) -> (&'static str, &'static str) {
    if recorded {
        ("saw hook repair", "`saw hook repair`")
    } else {
        ("saw hook install && saw hook repair", "`saw hook install`, then `saw hook repair`")
    }
}
