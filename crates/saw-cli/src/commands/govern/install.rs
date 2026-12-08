//! `saw govern install`: the command line it accepts.

use crate::arguments::{Command};

/// Return the `govern install` command.
pub fn command() -> Command {
    Command {
        name: "install",
        help: Some("check updates to git and gh in terminals too"),
        description: "Put saw in front of git and gh for your terminals and the shells agents run, so an incoming update is checked before it reaches the folder you are working in. Your editor is already covered. saw always falls back to the real tool, and `saw govern uninstall` takes it back.",
        examples: &[
            ("saw govern install", "cover your terminals"),
        ],
        ..Command::default()
    }
}
