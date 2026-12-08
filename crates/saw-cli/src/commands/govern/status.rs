//! `saw govern status`: the command line it accepts.

use crate::arguments::{Command};

/// Return the `govern status` command.
pub fn command() -> Command {
    Command {
        name: "status",
        help: Some("show whether terminals are covered"),
        description: "Say whether git and gh are checked in your terminals, and whether this shell is covered yet.",
        examples: &[
            ("saw govern status", "see whether terminals are covered"),
        ],
        ..Command::default()
    }
}
