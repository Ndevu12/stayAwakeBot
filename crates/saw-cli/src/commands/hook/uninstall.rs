//! `saw hook uninstall`: the command line it accepts.

use crate::arguments::{Command};
use crate::commands::shared_options;

/// Return the `hook uninstall` command.
pub fn command() -> Command {
    Command {
        name: "uninstall",
        help: Some("remove the scan-on-clone git hooks"),
        description: "Reverse `saw hook install`: remove saw's hooks, from new clones and from the repositories you gave them to or they have run in, and restore any hook of yours they ran before.",
        examples: &[
            ("saw hook uninstall", "stop scanning future clones"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
        ],
        ..Command::default()
    }
}
