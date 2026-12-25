//! `saw watch status`: the command line it accepts.

use crate::arguments::{Command, Opt};
use crate::commands::shared_options;

/// Return the `watch status` command.
pub fn command() -> Command {
    Command {
        name: "status",
        help: Some("say whether `saw watch` is in place"),
        description: "Say whether `saw watch` is in place, and what to run if it is not.",
        examples: &[
            ("saw watch status", "say whether saw watch is in place"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
        ],
        ..Command::default()
    }
}
