//! `saw govern trust`: the command line it accepts.

use crate::arguments::{Command, Opt};

/// Return the `govern trust` command.
pub fn command() -> Command {
    Command {
        name: "trust",
        help: Some("keep the git settings a repository sets for itself"),
        description: "Show the programs a repository's own git settings start, such as its hooks, filters and fsmonitor, and ask whether to keep them. When saw runs git in that repository itself, kept settings stay in force. Settings you have not kept do not start. saw asks again when they change. `--forget` stops keeping them. Keeping them needs a person at a terminal.",
        examples: &[
            ("saw govern trust", "keep this folder's settings"),
            ("saw govern trust --forget --repo ~/code/app", "stop keeping them"),
        ],
        options: vec![
            Opt::value(&["--repo"], "repo", None, "any folder in the repository").defaulting_to("."),
            Opt::flag(&["--forget"], "forget", "stop keeping the repository's settings"),
        ],
        ..Command::default()
    }
}
