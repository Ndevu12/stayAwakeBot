//! Says why saw does not replay a command before anything runs: git would run another program,
//! read what is typed, write outside the repository, or take settings a replay cannot honour.

use super::ReplayedCommand;
use super::command::RECURSION_KEYS;
use super::pull::reading::{NAMES_AN_OPTION_AS_A_REFSPEC, RUNS_A_PROGRAM, SETS_THE_UPSTREAM, UPDATES_SUBMODULES, read};
use super::replay::{MERGE_OPTIONS_SET, NOT_REPLAYED, sets_merge_options};
use crate::calls::typed_options::{KEY_PREFIXES_A_CALLER_MAY_NOT_SET, KEYS_A_CALLER_MAY_NOT_SET};
use crate::command_typing::subcommand_options::resolve;
use crate::exec_surface::rule_for;

pub const RUNS_OTHER_COMMANDS: &str = "a command that runs other commands cannot be checked";
pub const READS_STANDARD_INPUT: &str = "a command that reads what you type cannot be checked";
pub const WRITES_ELSEWHERE: &str = "a command that writes outside the folder's repository cannot be checked";
pub const UPDATES_SUBMODULES_REFUSED: &str = "a command that also updates submodules cannot be checked";
pub const SETS_THE_UPSTREAM_REFUSED: &str = "a pull that also sets the branch's upstream cannot be checked";
pub const OPTION_AS_A_REFSPEC: &str = "a pull that names an option as its repository or refspec cannot be checked";
const BUILT_IN_STRATEGIES: [&str; 6] = ["ort", "recursive", "resolve", "octopus", "ours", "subtree"];
const STRATEGY_SETTINGS: [&str; 2] = ["pull.twohead", "pull.octopus"];
const TAKES_A_STRATEGY: [&str; 3] = ["merge", "pull", "rebase"];

/// How saw treats a subcommand it replays: long options that write outside the repository, reading
/// standard input with no file named, and writing files with no working tree.
pub struct Replays {
    pub writes_elsewhere: &'static [&'static str],
    pub reads_input_without_a_file: bool,
    pub writes_files_without_a_working_tree: bool,
}

const PLAIN: Replays = Replays { writes_elsewhere: &[], reads_input_without_a_file: false, writes_files_without_a_working_tree: false };

/// Find how saw replays a subcommand, None for one it does not replay.
pub fn replays(sub: &str) -> Option<&'static Replays> {
    const READ_TREE: Replays = Replays { writes_elsewhere: &["--index-output"], ..PLAIN };
    const CHECKOUT_INDEX: Replays = Replays { writes_elsewhere: &["--prefix", "--temp"], ..PLAIN };
    const APPLY: Replays = Replays { writes_elsewhere: &["--unsafe-paths", "--build-fake-ancestor", "--output"], reads_input_without_a_file: true, writes_files_without_a_working_tree: true };
    match sub {
        "checkout" | "switch" | "restore" | "reset" | "merge" | "rebase" | "cherry-pick" | "revert" | "stash" | "update-index" | "update-ref" | "symbolic-ref" | "add"
        | "stage" | "pull" | "fetch" => Some(&PLAIN),
        "read-tree" => Some(&READ_TREE),
        "checkout-index" => Some(&CHECKOUT_INDEX),
        "apply" => Some(&APPLY),
        _ => None,
    }
}

/// Give the sentence for what a pull replay cannot honour, the kind itself when it names no other.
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

/// Say why saw does not replay a command, None for one it replays.
pub fn refusal(command: &ReplayedCommand) -> Option<String> {
    let Some(rules) = replays(&command.sub) else { return Some(NOT_REPLAYED.into()) };
    if runs_other_commands(&command.sub, &command.rest) {
        return Some(RUNS_OTHER_COMMANDS.into());
    }
    if command.sub == "pull" {
        let not_honoured = read(&command.rest).map_or("", |reading| reading.cannot_be_replayed());
        if !not_honoured.is_empty() {
            return Some(sentence_for(not_honoured));
        }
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
        if rule_for(key).is_some() || KEYS_A_CALLER_MAY_NOT_SET.contains(&lowered.as_str()) || KEY_PREFIXES_A_CALLER_MAY_NOT_SET.iter().any(|prefix| lowered.starts_with(prefix)) {
            return Some(RUNS_OTHER_COMMANDS.into());
        }
    }
    let (words, options) = split(&command.rest);
    if options.iter().any(|(name, value)| *name == "--stdin" || *name == "--index-info" || *value == Some("-")) {
        return Some(READS_STANDARD_INPUT.into());
    }
    if rules.reads_input_without_a_file && (words.is_empty() || words.contains(&"-")) {
        return Some(READS_STANDARD_INPUT.into());
    }
    if options.iter().any(|(name, _)| name.len() > 3 && rules.writes_elsewhere.iter().any(|option| option.starts_with(name))) {
        return Some(WRITES_ELSEWHERE.into());
    }
    None
}

/// Tell whether a command as typed has git run another program or an editor: an exec line, an
/// interactive edit, a merge strategy git does not build in, or a program to fetch with.
pub fn runs_other_commands(sub: &str, args: &[String]) -> bool {
    let (long_options, short_options): (&[&str], &str) = match sub {
        "rebase" => (&["--exec", "--interactive", "--edit-todo"], "xi"),
        "add" | "stage" => (&["--patch", "--interactive", "--edit"], "pie"),
        "merge" => (&["--edit"], "e"),
        "fetch" => (&["--upload-pack"], ""),
        _ => (&[], ""),
    };
    let takes_a_strategy = TAKES_A_STRATEGY.contains(&sub);
    if long_options.is_empty() && short_options.is_empty() && !takes_a_strategy {
        return false;
    }
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let Some(reading) = resolve(sub, &words) else { return true };
    if sub == "pull" && read(args).is_none_or(|pulled| pulled.cannot_be_replayed() == RUNS_A_PROGRAM) {
        return true;
    }
    reading.options.iter().any(|(name, value)| {
        let short = name.len() == 2 && name[1..].chars().next().is_some_and(|letter| short_options.contains(letter));
        long_options.contains(&name.as_str()) || short
            || (takes_a_strategy && matches!(name.as_str(), "--strategy" | "-s") && value.as_deref().is_none_or(|named| !BUILT_IN_STRATEGIES.contains(&named)))
    })
}

/// Separate words from options up to `--`, a joined value kept with its option.
fn split(rest: &[String]) -> (Vec<&str>, Vec<(&str, Option<&str>)>) {
    let (mut words, mut options) = (Vec::new(), Vec::new());
    for arg in rest {
        if arg == "--" {
            break;
        }
        if arg.starts_with("--") || (arg.starts_with('-') && arg != "-") {
            match arg.split_once('=') {
                Some((name, value)) => options.push((name, Some(value))),
                None => options.push((arg.as_str(), None)),
            }
        } else {
            words.push(arg.as_str());
        }
    }
    (words, options)
}
