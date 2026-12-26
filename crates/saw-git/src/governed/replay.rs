//! Runs the operator's command in its copy and reads what it changed, a fetch or a pull through the
//! operator's own transports from the `FETCH_HEAD` the folder holds.

use saw_platform::programs::Finished;
use saw_platform::sandbox::paths::real_path;

use crate::write::checkouts::checkouts;
use super::command::ReplayedCommand;
use super::fetches::replay_what_fetches;
use super::listings::{SettingsSeen, listed_settings};
use super::pull::table::GitVersion;
use super::pull::version::running_version;
use super::reproduce::Holding;
use super::result::{Ending, Replayed, read_result};
use super::{printed_text, ran};
use crate::calls::*;
use crate::commit_identity::named_in_the_environment;
use crate::{Call, Git, LOCAL_TIMEOUT, Request};

pub const NOT_REPLAYED: &str = "that command cannot be checked";
pub const NO_REMOTE: &str = "the repository has no remote to fetch from";
pub const FETCH_HEAD_NOT_COPIED: &str = "the repository's FETCH_HEAD could not be copied for the check";
pub const FETCH_HEAD_UNREAD: &str = "a fetch whose FETCH_HEAD cannot be read cannot be checked";
pub const SETTINGS_UNREAD: &str = "a command whose settings cannot be read cannot be checked";
pub const CHECKED_OUT_ELSEWHERE: &str = "a command that moves a branch another worktree has checked out cannot be checked";
pub const CHECKOUTS_UNREAD: &str = "a command whose repository's worktrees cannot be read cannot be checked";
pub const MERGE_OPTIONS_SET: &str = "a merge or pull whose settings choose its merge options or strategy cannot be checked";
/// The operator's merge and rebase settings a replay carries into its copy.
pub const CARRIED: [&str; 11] = [
    "merge.ff", "merge.autoStash", "merge.conflictStyle", "merge.log", "merge.renames", "merge.directoryRenames", "rebase.autoStash", "rebase.updateRefs",
    "rebase.rebaseMerges", "rebase.forkPoint", "rebase.backend",
];
const STRATEGY_SETTINGS: [&str; 2] = ["pull.twohead", "pull.octopus"];
const REPLAY_TIME_FACTOR: u32 = 5;
const REPLAYED_CALLS: [(&str, &Shape); 17] = [
    ("checkout", &REPLAYED_CHECKOUT), ("switch", &REPLAYED_SWITCH), ("restore", &REPLAYED_RESTORE), ("reset", &REPLAYED_RESET), ("merge", &REPLAYED_MERGE),
    ("rebase", &REPLAYED_REBASE), ("cherry-pick", &REPLAYED_CHERRY_PICK), ("revert", &REPLAYED_REVERT), ("stash", &REPLAYED_STASH),
    ("update-index", &REPLAYED_UPDATE_INDEX), ("update-ref", &REPLAYED_UPDATE_REF), ("symbolic-ref", &REPLAYED_SYMBOLIC_REF), ("add", &REPLAYED_ADD),
    ("stage", &REPLAYED_STAGE), ("read-tree", &REPLAYED_READ_TREE), ("checkout-index", &REPLAYED_CHECKOUT_INDEX), ("apply", &REPLAYED_APPLY),
];

/// Reads the version of the git saw runs, None when git does not say.
pub type VersionReader = dyn Fn(&Git) -> Option<GitVersion>;

/// Run a command in its copy and read what it changed, or say why a replay cannot be read.
/// `signing` holds the `-c` settings that sign the commits the command makes.
pub fn replay(git: &Git, holding: &Holding, command: &ReplayedCommand, signing: &[String]) -> Result<Replayed, String> {
    replay_with(git, holding, command, signing, &running_version)
}

/// Run a command in its copy and read what it changed, or say why a replay cannot be read. A pull
/// reads the version of git with `version_of_git`.
pub fn replay_with(git: &Git, holding: &Holding, command: &ReplayedCommand, signing: &[String], version_of_git: &VersionReader) -> Result<Replayed, String> {
    if matches!(command.sub.as_str(), "pull" | "fetch") {
        return replay_what_fetches(git, holding, command, signing, version_of_git);
    }
    let Some((_, shape)) = REPLAYED_CALLS.iter().find(|(sub, _)| *sub == command.sub) else { return Err(NOT_REPLAYED.into()) };
    let seen = settings_listed(git, holding, command, CONFIG_REPLAY_SETTINGS.call(), OPERATOR_REPLAY_SETTINGS.call())?;
    if command.sub == "merge" && chooses_how_to_merge(&seen) {
        return Err(MERGE_OPTIONS_SET.into());
    }
    let mut options: Vec<String> = signing.to_vec();
    options.extend(carried_settings(&seen));
    options.extend(command.settings_given());
    options.push("--no-literal-pathspecs".into());
    options.extend(command.flags.iter().cloned());
    if !command.namespace.is_empty() {
        options.push(format!("--namespace={}", command.namespace));
    }
    let place = if holding.location.has_a_working_tree() { holding.work.join(&holding.location.prefix) } else { holding.work.clone() };
    let words: Vec<&str> = command.rest.iter().map(String::as_str).collect();
    let mut request = Request::new(Some(&place), shape.with(&words));
    request.typed_options = options;
    request.identity = named_in_the_environment(&git.inherited);
    request.timeout = LOCAL_TIMEOUT * REPLAY_TIME_FACTOR;
    let done = ran(git, &request);
    let exit_code = done.as_ref().and_then(|done| done.code);
    let ending = Ending { exit_code, ..ended(done) };
    leaving_other_checkouts(git, holding, command, read_result(git, holding, ending))
}

/// Read whether git finished and what it wrote, each line ending written as `\n`.
pub(super) fn ended(done: Option<Finished>) -> Ending {
    let Some(done) = done else { return Ending::default() };
    Ending { finished: done.succeeded(), output: (printed_text(&done.stdout), printed_text(&done.stderr)), ..Ending::default() }
}

/// Read the settings a command sees: those it gives, then those `in_folder` lists in its
/// repository, then those `operator` lists in the operator's own settings.
pub(super) fn settings_listed(git: &Git, holding: &Holding, command: &ReplayedCommand, in_folder: Call, operator: Call) -> Result<SettingsSeen, String> {
    let variables = command.location_variables();
    let mut in_folder = Request::new(Some(&holding.location.folder), in_folder);
    in_folder.command_location_options = command.location_options();
    in_folder.operator_repository_variables = Some(&variables);
    let listed = |done: Option<Finished>| match done {
        Some(done) if done.code == Some(0) => Ok(listed_settings(&done.stdout)),
        Some(done) if done.code == Some(1) => Ok(Vec::new()),
        _ => Err(SETTINGS_UNREAD.to_string()),
    };
    let folder = listed(ran(git, &in_folder));
    let operator = listed(ran(git, &Request::new(None, operator)));
    Ok(SettingsSeen { given: command.typed.settings.clone(), folder: folder?, operator: operator? })
}

/// List the `-c` arguments that give the copy each carried setting the command sees.
pub(super) fn carried_settings(seen: &SettingsSeen) -> Vec<String> {
    let mut given = Vec::new();
    for key in CARRIED {
        if let Some(value) = seen.read(key) {
            given.push("-c".to_string());
            given.push(value.map_or_else(|| key.to_string(), |value| format!("{key}={value}")));
        }
    }
    given
}

/// Tell whether the repository's or the operator's settings set a branch's merge options or a
/// merge strategy.
pub(super) fn chooses_how_to_merge(seen: &SettingsSeen) -> bool {
    seen.folder.iter().chain(&seen.operator).any(|(key, _)| sets_merge_options(key) || STRATEGY_SETTINGS.contains(&key.to_ascii_lowercase().as_str()))
}

/// Tell whether a setting key names a branch's merge options.
pub fn sets_merge_options(key: &str) -> bool {
    let (section, rest) = key.split_once('.').unwrap_or((key, ""));
    let (subsection, name) = rest.rsplit_once('.').unwrap_or(("", rest));
    section.eq_ignore_ascii_case("branch") && !subsection.is_empty() && name.eq_ignore_ascii_case("mergeoptions")
}

/// Hold a result to the branches other worktrees have checked out: a rebase or a pull leaves them
/// where they are, and any other command that moves one is refused.
pub(super) fn leaving_other_checkouts(git: &Git, holding: &Holding, command: &ReplayedCommand, mut result: Replayed) -> Result<Replayed, String> {
    if !result.refs.iter().any(|change| change.name.starts_with(b"refs/heads/")) {
        return Ok(result);
    }
    let listed: Vec<(std::path::PathBuf, String)> = checkouts(git, &holding.location.folder)
        .map_err(|_| CHECKOUTS_UNREAD.to_string())?
        .into_iter()
        .map(|(checkout, head)| (checkout.git_dir, head))
        .collect();
    let own = real_path(&holding.location.git_dir);
    let branch = |head: &String| head.strip_prefix("ref: ").map(String::from);
    let held_here: Vec<String> = listed.iter().filter(|(git_dir, _)| real_path(git_dir) == own).filter_map(|(_, head)| branch(head)).collect();
    let held_elsewhere: Vec<String> = listed.iter().filter(|(git_dir, _)| real_path(git_dir) != own).filter_map(|(_, head)| branch(head)).filter(|name| !held_here.contains(name)).collect();
    let as_a_head = |name: &[u8]| String::from_utf8_lossy(name).into_owned();
    let moved = |name: &[u8]| name.starts_with(b"refs/heads/") && held_elsewhere.contains(&as_a_head(name));
    if !result.refs.iter().any(|change| moved(&change.name)) {
        return Ok(result);
    }
    if !matches!(command.sub.as_str(), "rebase" | "pull") {
        return Err(CHECKED_OUT_ELSEWHERE.into());
    }
    result.refs.retain(|change| !held_elsewhere.contains(&as_a_head(&change.name)));
    Ok(result)
}

