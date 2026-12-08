//! `saw watch stop`: the command line it accepts.

use crate::arguments::{Command};
use crate::commands::shared_options;

/// Return the `watch stop` command.
pub fn command() -> Command {
    Command {
        name: "stop",
        help: Some("take `saw watch` back"),
        description: "Take `saw watch` back. Removes what saw placed and leaves anything else under that name alone.",
        examples: &[
            ("saw watch stop", "take saw watch back"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
        ],
        ..Command::default()
    }
}
