//! `saw hook repair`: the command line it accepts.

use crate::arguments::{Command, Opt};
use crate::commands::shared_options;

/// Return the `hook repair` command.
pub fn command() -> Command {
    Command {
        name: "repair",
        help: Some("put back the hooks saw installed"),
        description: "Put back every hook saw installed and set aside whatever stood in its place. Nothing is deleted: what is set aside is kept, with a record of where it came from, for you to examine.",
        examples: &[
            ("saw hook repair", "after `saw audit` reports an altered saw hook"),
            ("saw hook repair --json", "the same result, for a program to read"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
        ],
        ..Command::default()
    }
}
