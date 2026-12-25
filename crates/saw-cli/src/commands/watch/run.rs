//! `saw watch run`: the command line it accepts.

use crate::arguments::{Command};

/// Return the `watch run` command.
pub fn command() -> Command {
    Command {
        name: "run",
        ..Command::default()
    }
}
