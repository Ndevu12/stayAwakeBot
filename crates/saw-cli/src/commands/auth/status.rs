//! `saw auth status`: the command line it accepts.

use crate::arguments::{Command, Opt};
use crate::commands::shared_options;

/// Return the `auth status` command.
pub fn command() -> Command {
    Command {
        name: "status",
        help: Some("show active credential + capability gate for key intents"),
        description: "Report the active credential — source, actor, whether it is live — its scopes or capabilities, whether a StayAwakeBot App is configured, and an intent gate: for each key action (read a remote, open a fix PR, open a guard PR) whether this credential is allowed, what is missing, and the command that fixes it. Exits non-zero when a live credential cannot open a guard PR, so it drops into CI.",
        examples: &[
            ("saw auth status", "credential, capabilities and the intent gate"),
            ("saw auth status --json", "machine-readable, for a CI gate"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
        ],
        ..Command::default()
    }
}
