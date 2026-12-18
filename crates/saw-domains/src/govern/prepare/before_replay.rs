//! Answers a git command before saw replays it: settings that make git run files from the folder,
//! a command saw does not replay, one that also updates submodules, and one with no working tree.

use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::governed::asked::{records_a_submodule, recurses_into_submodules, settings_in_file};
use saw_git::command_typing::subcommand_options::{is_listed, resolve};
use saw_git::governed::refusal::{refusal, replays};
use saw_git::governed::replay::NOT_REPLAYED;
use saw_git::governed::runs_from_the_folder::{lies_in_a_working_tree, lies_in_any_working_tree, settings_running_working_tree_files, top_of};
use saw_git::governed::{ReplayedCommand, locate};

use super::seams::CONTINUES_A_REBASE;
use super::sent_for_what_it_names::sent_for_what_it_names;

pub const BRINGS_NOTHING: &str = "the command brings no files in";
pub const NO_WORKING_TREE: &str = "the repository the command acts on has no working tree";
pub const UPDATES_SUBMODULES: &str = "a command that also updates submodules cannot be checked";
pub const PUSHES_INTO_A_FOLDER: &str = "a push into a repository with files on this machine cannot be checked";
pub const FETCHES: &str = "the command fetches outside the check; fetch with git fetch instead";
const WORKTREE_WORDS_THAT_BRING_NOTHING: [&str; 7] = ["list", "lock", "unlock", "move", "prune", "remove", "repair"];
const SUBMODULE_WORDS_THAT_BRING_NOTHING: [&str; 9] = ["", "status", "init", "deinit", "sync", "summary", "absorbgitdirs", "set-branch", "set-url"];
const SAYS_NO: [&str; 4] = ["no", "false", "off", "0"];
const SAYS_YES: [&str; 4] = ["true", "yes", "on", "1"];

/// An answer given before a replay.
#[derive(Debug, Clone, PartialEq)]
pub enum Before {
    /// The stand-in runs the command as typed.
    Passthrough(String),
    /// Saw checked the command and asks the user first.
    Asks(String),
    /// Saw cannot check the command. Names the folder it creates, if any.
    Unchecked(String, Option<String>),
    /// The command continues a rebase in progress.
    ContinuesARebase,
}

/// Answer a git command before it is replayed, None for a command saw replays.
pub fn before_replay(git: &Git, folder: &Path, command: &ReplayedCommand, brings_no_files: bool) -> Option<Before> {
    let answer = answer_before_replay(git, folder, command, brings_no_files);
    let fetches = matches!(&answer, Some(Before::Unchecked(reason, _)) if reason == FETCHES);
    if (answer.is_none() || fetches) && without_a_working_tree(git, folder, command) {
        return Some(Before::Passthrough(NO_WORKING_TREE.into()));
    }
    answer
}

fn answer_before_replay(git: &Git, folder: &Path, command: &ReplayedCommand, brings_no_files: bool) -> Option<Before> {
    let top = top_of(git, folder);
    let runs = settings_running_working_tree_files(git, folder, top.as_deref(), &command.typed.settings, None);
    if !runs.is_empty() {
        return Some(Before::Asks(runs_sentence(&runs)));
    }
    let named = setting_files_running_folder_files(git, folder, top.as_deref(), &command.typed.setting_files);
    if !named.is_empty() {
        return Some(Before::Asks(runs_sentence(&named)));
    }
    if command.sub == "push" && lets_a_push_write(&command.typed.settings) {
        return Some(Before::Unchecked(PUSHES_INTO_A_FOLDER.into(), None));
    }
    if brings_no_files {
        return Some(sent_for_what_it_names(git, folder, top.as_deref(), command));
    }
    if command.sub == "merge" && command.rest == ["--continue"] {
        return Some(Before::Passthrough(BRINGS_NOTHING.into()));
    }
    if command.sub == "rebase" && resolve("rebase", &words(command)).is_some_and(|reading| reading.last(&["--continue", "--skip"]).is_some()) {
        let _ = CONTINUES_A_REBASE;
        return Some(Before::ContinuesARebase);
    }
    let bringing_nothing: Option<&[&str]> = match command.sub.as_str() {
        "worktree" => Some(&WORKTREE_WORDS_THAT_BRING_NOTHING),
        "submodule" => Some(&SUBMODULE_WORDS_THAT_BRING_NOTHING),
        _ => None,
    };
    if let Some(bringing_nothing) = bringing_nothing {
        let word = command.rest.iter().find(|arg| !arg.starts_with('-')).map_or("", String::as_str);
        if bringing_nothing.contains(&word) {
            return Some(Before::Passthrough(BRINGS_NOTHING.into()));
        }
        return Some(Before::Unchecked(NOT_REPLAYED.into(), folder_it_creates(command)));
    }
    if let Some(why) = refusal(command) {
        return Some(Before::Unchecked(why, folder_it_creates(command)));
    }
    updates_submodules(git, folder, top.as_deref(), command).then(|| Before::Unchecked(UPDATES_SUBMODULES.into(), None))
}

fn words(command: &ReplayedCommand) -> Vec<&str> {
    command.rest.iter().map(String::as_str).collect()
}

/// Say which settings make git run files from the folder.
pub(super) fn runs_sentence(settings: &[String]) -> String {
    format!("the command makes git run files from this folder ({}); check them first", settings.join(", "))
}

/// Tell whether settings let a push into this repository update its working tree.
pub(super) fn lets_a_push_write(settings: &[(String, Option<String>)]) -> bool {
    settings.iter().any(|(key, value)| key.eq_ignore_ascii_case("receive.denycurrentbranch") && value.as_deref().unwrap_or_default().trim().eq_ignore_ascii_case("updateinstead"))
}

/// Pick the configuration files the environment names that lie in a working tree, or whose
/// settings make git run a file or folder there.
fn setting_files_running_folder_files(git: &Git, folder: &Path, top: Option<&Path>, files: &[String]) -> Vec<String> {
    let mut picked = Vec::new();
    for name in files {
        let named = saw_git::governed::runs_from_the_folder::places::expanded(git, name);
        let path = if named.is_absolute() { named } else { folder.join(named) };
        if lies_in_any_working_tree(git, &path, top, folder) {
            picked.push(name.clone());
            continue;
        }
        let settings = settings_in_file(git, &path);
        picked.extend(settings_running_working_tree_files(git, folder, top, &settings, path.parent()));
    }
    picked
}

/// Tell whether a command would also update submodules in the folder, which a replay never does.
fn updates_submodules(git: &Git, folder: &Path, top: Option<&Path>, command: &ReplayedCommand) -> bool {
    let reading = resolve(&command.sub, &words(command));
    let asked = reading.as_ref().and_then(|reading| reading.last(&["--recurse-submodules", "--no-recurse-submodules"]));
    let recurses = match (&reading, asked) {
        (None, _) if is_listed(&command.sub) => true,
        (Some(reading), Some("--recurse-submodules")) => !reading.values("--recurse-submodules").last().is_some_and(|value| SAYS_NO.contains(&value.to_lowercase().as_str())),
        (_, Some(_)) => false,
        _ => {
            let given: Vec<&Option<String>> = command.typed.settings.iter().filter(|(key, _)| key.eq_ignore_ascii_case("submodule.recurse")).map(|(_, value)| value).collect();
            match given.last() {
                Some(value) => value.as_deref().is_none_or(|value| SAYS_YES.contains(&value.trim().to_lowercase().as_str())),
                None => recurses_into_submodules(git, folder),
            }
        }
    };
    let Some(top) = top.filter(|_| recurses) else { return false };
    top.join(".gitmodules").exists() || records_a_submodule(git, top)
}

/// Tell whether git gives a command no working tree in the repository it acts on, that repository
/// lies outside every working tree, and the command writes no files without one.
fn without_a_working_tree(git: &Git, folder: &Path, command: &ReplayedCommand) -> bool {
    if replays(&command.sub).is_some_and(|rules| rules.writes_files_without_a_working_tree) {
        return false;
    }
    let Ok(location) = locate(git, folder, command) else { return false };
    let above = location.git_dir.parent().map_or_else(PathBuf::new, Path::to_path_buf);
    !location.has_a_working_tree() && !lies_in_a_working_tree(git, &above.to_string_lossy(), folder)
}

/// Find the folder a clone or a `worktree add` creates, named the way git names it.
pub fn folder_it_creates(command: &ReplayedCommand) -> Option<String> {
    let rest = words(command);
    if command.sub == "worktree" && rest.first() == Some(&"add") {
        return resolve("worktree add", &rest[1..]).and_then(|added| added.words.first().cloned());
    }
    if command.sub != "clone" {
        return None;
    }
    let reading = resolve("clone", &rest)?;
    if reading.words.len() >= 2 {
        return Some(reading.words[1].clone());
    }
    let first = reading.words.first()?.trim_end_matches('/');
    let first = first.strip_suffix("/.git").unwrap_or(first).replace(':', "/");
    let mut name = first.rsplit('/').next().unwrap_or("").to_string();
    for suffix in [".git", ".bundle"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            name = stripped.to_string();
        }
    }
    let bare = matches!(reading.last(&["--bare", "--no-bare", "--mirror", "--no-mirror"]), Some("--bare" | "--mirror"));
    let name = if bare { format!("{name}.git") } else { name };
    (!name.is_empty()).then_some(name)
}
