//! `saw mcp`: the command line it accepts.

use crate::arguments::{Command};

/// Return the `mcp` command.
pub fn command() -> Command {
    Command {
        name: "mcp",
        help: Some("answer an editor's agent"),
        description: "Speak the Model Context Protocol on standard input and output, so an editor's agent can ask for a verdict before it installs or runs anything. The answers are the same documents as saw scan --json and saw audit --json. This does not change files. If the session cannot start, nothing is verified.",
        examples: &[
            ("saw mcp", "what an editor launches and keeps open"),
        ],
        ..Command::default()
    }
}
