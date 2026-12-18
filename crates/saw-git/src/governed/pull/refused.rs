//! Refuses a pull whose options or settings have git run a program, update submodules, set the
//! upstream, choose its merge options or name an option in place of a repository, before anything runs.

use super::reading::{NAMES_AN_OPTION_AS_A_REFSPEC, RUNS_A_PROGRAM, SETS_THE_UPSTREAM, UPDATES_SUBMODULES, read};
use crate::command_typing::subcommand_options::resolve;
use crate::governed::ReplayedCommand;
use crate::governed::command::RECURSION_KEYS;
use crate::governed::replay::{MERGE_OPTIONS_SET, sets_merge_options};

pub const RUNS_OTHER_COMMANDS: &str = "a command that runs other commands cannot be checked";
pub const UPDATES_SUBMODULES_REFUSED: &str = "a command that also updates submodules cannot be checked";
pub const SETS_THE_UPSTREAM_REFUSED: &str = "a pull that also sets the branch's upstream cannot be checked";
pub const OPTION_AS_A_REFSPEC: &str = "a pull that names an option as its repository or refspec cannot be checked";
const BUILT_IN_STRATEGIES: [&str; 6] = ["ort", "recursive", "resolve", "octopus", "ours", "subtree"];
const STRATEGY_SETTINGS: [&str; 2] = ["pull.twohead", "pull.octopus"];

/// Give the sentence for what a replay cannot honour, the kind itself when it names no other.
pub fn sentence_for(kind: &str) -> String {
    match kind {
        RUNS_A_PROGRAM => RUNS_OTHER_COMMANDS,
        UPDATES_SUBMODULES => UPDATES_SUBMODULES_REFUSED,
        SETS_THE_UPSTREAM => SETS_THE_UPSTREAM_REFUSED,
        NAMES_AN_OPTION_AS_A_REFSPEC => OPTION_AS_A_REFSPEC,
        other => other,
    }
    .to_string()
}

/// Say why a pull is not replayed: an option or setting that runs a program, names a strategy git
/// does not build in or sets merge options, or one a replay cannot honour. None for a replayed pull.
pub fn refusal(command: &ReplayedCommand) -> Option<String> {
    let words: Vec<&str> = command.rest.iter().map(String::as_str).collect();
    let Some(resolved) = resolve("pull", &words) else { return Some(RUNS_OTHER_COMMANDS.into()) };
    let reading = read(&command.rest);
    if reading.as_ref().is_none_or(|reading| reading.cannot_be_replayed() == RUNS_A_PROGRAM) {
        return Some(RUNS_OTHER_COMMANDS.into());
    }
    let not_built_in = |value: Option<&str>| value.is_none_or(|name| !BUILT_IN_STRATEGIES.contains(&name));
    if resolved.options.iter().any(|(name, value)| matches!(name.as_str(), "--strategy" | "-s") && not_built_in(value.as_deref())) {
        return Some(RUNS_OTHER_COMMANDS.into());
    }
    let not_honoured = reading.as_ref().map_or("", |reading| reading.cannot_be_replayed());
    if !not_honoured.is_empty() {
        return Some(sentence_for(not_honoured));
    }
    for (key, value) in &command.typed.settings {
        let lowered = key.to_ascii_lowercase();
        if RECURSION_KEYS.contains(&lowered.as_str()) {
            continue;
        }
        if STRATEGY_SETTINGS.contains(&lowered.as_str()) && value.as_deref().unwrap_or_default().split_whitespace().any(|name| !BUILT_IN_STRATEGIES.contains(&name)) {
            return Some(RUNS_OTHER_COMMANDS.into());
        }
        if sets_merge_options(key) {
            return Some(MERGE_OPTIONS_SET.into());
        }
    }
    None
}
