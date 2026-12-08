//! `saw capabilities`: the command line it accepts.

use crate::arguments::{Command, Opt};
use crate::commands::shared_options;

/// Return the `capabilities` command.
pub fn command() -> Command {
    Command {
        name: "capabilities",
        help: Some("what this saw supports, for tools that run it"),
        description: "Print this saw's version, the schema version of each JSON document it prints, and the features it has. A program that runs saw reads this instead of comparing version numbers. Offline and read-only.",
        examples: &[
            ("saw capabilities --json", "for a program to read"),
            ("saw capabilities", "the same, for a person"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
        ],
        ..Command::default()
    }
}
