//! `saw intro`: the command line it accepts.

use crate::arguments::{Command};
use crate::commands::shared_options;

/// Return the `intro` command.
pub fn command() -> Command {
    Command {
        name: "intro",
        aliases: &["welcome"],
        help: Some("a 60-second tour of saw"),
        description: "A branded tour: what saw is, the four verbs, why it is safe to run, and how to gate CI. It runs no scan and touches nothing. Bare `saw` prints the shorter welcome; the full command list is always at `saw -h`.",
        examples: &[
            ("saw", "the short welcome banner"),
            ("saw intro", "the fuller tour"),
            ("saw intro | cat", "plain text — colour drops when piped"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
        ],
        ..Command::default()
    }
}
