//! Tests that no command's help uses a term only saw's own developers know, and that each names the config it reads.

use saw_cli::arguments::Command;
use saw_cli::commands;
use saw_present::command_line::help;

const INTERNAL_TERMS: [&str; 7] = ["capabilities:", "host denials", "SAW Guard", "Read-only", "read-back", "intent/capability", "entry points"];

/// The commands whose help uses a term in its plain sense.
const PLAIN_IN: [(&str, &str); 4] = [("saw scan", "Read-only"), ("saw scan", "entry points"), ("saw audit", "Read-only"), ("saw guard check", "Read-only")];

/// Give each command's name as typed and its help, the root first.
fn every_help(command: &Command, prog: &str, found: &mut Vec<(String, String)>) {
    found.push((prog.to_string(), help::render(command, prog, 200)));
    for sub in &command.subcommands {
        every_help(sub, &format!("{prog} {}", sub.name), found);
    }
}

#[test]
fn no_command_help_uses_an_internal_term() {
    let mut helps = Vec::new();
    every_help(&commands::root(), "saw", &mut helps);
    assert!(helps.len() > 30, "only {} commands were read", helps.len());
    let mut used = Vec::new();
    for (command, text) in &helps {
        assert!(!text.is_empty(), "{command}");
        used.extend(INTERNAL_TERMS.iter().filter(|term| text.contains(**term)).map(|term| (command.as_str(), *term)));
    }
    used.sort_unstable();
    let mut allowed = PLAIN_IN.to_vec();
    allowed.sort_unstable();
    assert_eq!(used, allowed);
}

#[test]
fn the_help_of_every_command_that_takes_a_config_says_which_one_it_reads() {
    let mut helps = Vec::new();
    every_help(&commands::root(), "saw", &mut helps);
    let named: Vec<&str> = helps.iter().filter(|(_, text)| text.contains("default: the one saw's hooks were installed with")).map(|(command, _)| command.as_str()).collect();
    assert_eq!(named, ["saw scan", "saw fix", "saw discard", "saw investigate", "saw guard check", "saw guard setup", "saw guard drift"]);
    assert!(helps.iter().all(|(_, text)| !text.contains("when present")));
}
