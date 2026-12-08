//! `saw govern uninstall`: the command line it accepts.

use crate::arguments::{Command};

/// Return the `govern uninstall` command.
pub fn command() -> Command {
    Command {
        name: "uninstall",
        help: Some("stop checking updates in terminals"),
        description: "Take saw back out of git and gh for your terminals. Your editor is unaffected.",
        examples: &[
            ("saw govern uninstall", "stop covering your terminals"),
        ],
        ..Command::default()
    }
}
