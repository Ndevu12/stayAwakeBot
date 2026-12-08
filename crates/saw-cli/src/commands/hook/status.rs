//! `saw hook status`: the command line it accepts.

use crate::arguments::{Command, Opt};
use crate::commands::shared_options;

/// Return the `hook status` command.
pub fn command() -> Command {
    Command {
        name: "status",
        help: Some("show whether saw's hooks are in place"),
        description: "Report whether saw's hooks are in place and will run, and warn when something would stop them.",
        examples: &[
            ("saw hook status", "are the hooks in place, and will they run?"),
            ("saw hook status --json", "the same answer, for a program to read"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
        ],
        ..Command::default()
    }
}
