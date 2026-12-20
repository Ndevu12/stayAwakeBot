//! Finds a global git configuration that makes git run an attacker's command on ordinary
//! operations. Only the global configuration: a scanned repository's own settings are the scan's.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use saw_git::exec_surface::{rule_for, Runs};
use saw_git::global_settings::list_global_settings as run_global_listing;
use saw_git::{Git, GitError};
use saw_platform::env::Environment;
use saw_platform::sandbox::paths::expand_user;
use saw_utils::characters::{is_space, lowercase_text};
use saw_utils::program_text::{decoded_text, stripped, words};

use super::git_hooks::{configured_hook_command, configured_hook_events, is_saws_own_hook, SawsHookInstall};
use super::others_may_write;
use super::signals::{runs_fetched_or_scratch_code, under_scratch};
use crate::host::models::HygieneIssue;
use crate::host::outcome::CheckStopped;
use saw_utils::characters::first_characters;

const BOOLEAN_WORDS: &[&str] = &["true", "false", "yes", "no", "on", "off", "1", "0"];

/// What listing the global git settings gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlobalSettingsListing {
    /// git could not be run.
    NotRun,
    /// git ran and would not list them.
    Refused,
    /// git listed them, NUL-separated, as text.
    Listed(String),
}

/// List the global git settings, run from no repository. Takes the git handle. Returns the listing.
pub fn list_global_settings(git: &Git) -> GlobalSettingsListing {
    match run_global_listing(git) {
        Ok(done) if done.succeeded() => GlobalSettingsListing::Listed(decoded_text(&done.stdout)),
        Ok(_) | Err(GitError::Failed(_)) => GlobalSettingsListing::Refused,
        Err(_) => GlobalSettingsListing::NotRun,
    }
}

/// Read the global settings from a listing. Takes the listing. Returns each key and value, none for
/// a listing git did not give.
pub fn global_settings(listing: &GlobalSettingsListing) -> Vec<(String, String)> {
    let GlobalSettingsListing::Listed(text) = listing else { return Vec::new() };
    text.split('\0')
        .filter(|record| !record.is_empty())
        .map(|record| record.split_once('\n').map_or((record.to_string(), String::new()), |(key, value)| (key.to_string(), value.to_string())))
        .collect()
}

/// Name where git looks for a global configuration, in its own order, each variable read in the
/// operating system's form. Takes the environment. Returns the paths.
pub fn global_git_config_paths(env: &Environment) -> Vec<PathBuf> {
    if let Some(chosen) = env.untrimmed_path("GIT_CONFIG_GLOBAL") {
        return vec![chosen];
    }
    let home = env.home();
    let base = env.untrimmed_path("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
    vec![base.join("git").join("config"), home.join(".gitconfig")]
}

/// Tell whether git has a global configuration to read: something is at one of its paths, readable
/// or not. Takes the paths. Returns the answer.
pub fn has_global_git_config(paths: &[PathBuf]) -> bool {
    paths.iter().any(|path| match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) => !matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    })
}

/// Tell a host with nothing configured from one whose configuration was never read. Takes the
/// configuration paths and the lister, asked when a configuration exists. Returns why the check
/// could not see everything, or None.
pub fn git_config_predicate(paths: &[PathBuf], list: impl FnOnce() -> GlobalSettingsListing) -> Option<String> {
    if !has_global_git_config(paths) {
        return None;
    }
    match list() {
        GlobalSettingsListing::NotRun => Some(
            "Your global git settings could not be read because git could not be run, so whether they make git run a program is not known. Check that git runs, then audit again."
                .to_string(),
        ),
        GlobalSettingsListing::Refused => Some(
            "git would not list your global git settings, so whether they make git run a program is not known. Check them with `git config --global --list`."
                .to_string(),
        ),
        GlobalSettingsListing::Listed(_) => None,
    }
}

/// Read the command line a setting makes git run. Takes the key and its value. Returns the command
/// line, or None for a key that runs no command.
fn command_git_runs(key: &str, value: &str) -> Option<String> {
    let rule = rule_for(key)?;
    match rule.runs {
        Runs::HooksDirectory | Runs::EnablesTransport => None,
        Runs::ExtTransport => rule.command(key, Some(value), None),
        _ if rule.bang => Some(value.strip_prefix('!').map_or(value, |rest| rest.trim_start_matches(is_space)).to_string()),
        _ => Some(value.to_string()),
    }
}

fn issue(id: &str, severity: &str, title: &str, detail: String, remediation: &str) -> HygieneIssue {
    HygieneIssue::new(id, severity, title, &detail, remediation)
}

/// Find a global git setting that runs an attacker's command: a non-boolean `core.fsmonitor`, a
/// `core.hooksPath` under a world-writable or scratch folder, any command-running setting that
/// fetches, decodes or runs from a scratch folder, and a hook set globally that is not saw's own.
/// Takes the settings, the home folder and what `saw hook install` recorded. Returns the findings,
/// or what stopped the check.
pub fn check_git_config_execution(pairs: &[(String, String)], home: &Path, install: Option<&SawsHookInstall>) -> Result<Vec<HygieneIssue>, CheckStopped> {
    let mut issues = Vec::new();
    let (hook_events, hooks_off) = configured_hook_events(pairs);
    for (key, value) in pairs {
        let val = stripped(value);
        if val.is_empty() {
            continue;
        }
        let shown = first_characters(val, 120);
        if key == "core.fsmonitor" {
            if BOOLEAN_WORDS.contains(&lowercase_text(val).as_str()) {
                continue;
            }
            let program = words(val).first().map(|program| expand_user(program, home).to_string_lossy().into_owned());
            if runs_fetched_or_scratch_code(val)? || program.is_some_and(|program| under_scratch(&program, home)) {
                issues.push(issue("git-fsmonitor-command", "warning", "git core.fsmonitor runs a suspicious command on every operation",
                    format!("Global git config sets core.fsmonitor = {shown} — git runs this on every repository operation (T1546), and it fetch/decode-execs or runs from a world-writable scratch dir — an exec-on-every-git-command persistence hook."),
                    "Unset it: git config --global --unset core.fsmonitor."));
            } else {
                issues.push(issue("git-fsmonitor-external", "info", "git core.fsmonitor runs an external file-system monitor",
                    format!("Global git config sets core.fsmonitor = {shown} — git runs this on every operation. Legitimate for a large-monorepo monitor (Watchman / rs-git-fsmonitor); verify you installed it."),
                    "If unfamiliar, unset it: git config --global --unset core.fsmonitor."));
            }
        } else if key == "core.hookspath" {
            let hook_folder = expand_user(val, home);
            if others_may_write(&hook_folder) || under_scratch(&hook_folder.to_string_lossy(), home) {
                issues.push(issue("git-hookspath-unsafe", "warning", "git core.hooksPath points at an unsafe directory",
                    format!("Global core.hooksPath = {shown} is world-writable or under a scratch dir — any git operation runs hooks an attacker can plant (T1546)."),
                    "Point core.hooksPath at a directory only you can write, or unset it."));
            } else {
                issues.push(issue("git-hookspath-set", "info", "git core.hooksPath is set globally",
                    format!("Global core.hooksPath = {shown} — every repo runs hooks from here. Verify it's a directory you control."),
                    "If unfamiliar, unset it: git config --global --unset core.hooksPath."));
            }
        } else if let Some(command) = command_git_runs(key, val) {
            let hook = configured_hook_command(key);
            let events = hook.and_then(|hook| hook_events.get(hook)).cloned().unwrap_or_default();
            if runs_fetched_or_scratch_code(&command)? {
                issues.push(issue("git-config-fetch-exec", "warning", &format!("git {key} runs a fetch-to-shell command"),
                    format!("Global git config sets {key} = {shown} — git executes this value and it fetches/decodes-and-runs code or runs from a scratch dir (T1546)."),
                    &format!("Remove it: git config --global --unset {key} (or fix the alias). Treat the host as possibly compromised if you did not set it.")));
            } else if let Some(hook) = hook.filter(|hook| !hooks_off.contains(*hook) && !is_saws_own_hook(hook, val, &events, install)) {
                let on = if events.is_empty() { "no event yet".to_string() } else { events.join(", ") };
                issues.push(issue("git-hook-command-set", "info", &format!("git hook {hook} is set globally"),
                    format!("Global git config sets {key} = {shown} — git 2.54 and later run it in every repository on: {on}. Verify you set it up."),
                    &format!("If unfamiliar, remove the [hook \"{hook}\"] section: git config --global --edit.")));
            }
        }
    }
    Ok(issues)
}
