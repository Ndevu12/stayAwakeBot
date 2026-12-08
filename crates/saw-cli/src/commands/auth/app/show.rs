//! `saw auth app show`: the command line it accepts.

use crate::arguments::{Command};
use crate::commands::shared_options;

/// Return the `auth app show` command.
pub fn command() -> Command {
    Command {
        name: "show",
        help: Some("show whether a local StayAwakeBot App config is present"),
        description: "Show the local App config — id, name, slug, installation — with the URLs for installing it on another account or org and for its settings page.",
        examples: &[
            ("saw auth app show", "which App is configured, and where"),
            ("saw auth app register", "none configured? register one"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
        ],
        ..Command::default()
    }
}
