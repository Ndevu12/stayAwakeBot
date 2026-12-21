//! `saw auth`: the command line it accepts and its run.

mod app;
mod registering;
pub mod run;
pub mod session;
mod status;

pub use run::{run, AuthRun};

use crate::arguments::{Command};
use crate::commands::shared_options;

/// Return the `auth` command.
pub fn command() -> Command {
    Command {
        name: "auth",
        aliases: &["a"],
        help: Some("show GitHub credential/capability status; register a StayAwakeBot GitHub App"),
        description: "Show your GitHub credential and capability status, and register an operator-managed StayAwakeBot GitHub App. Most of saw works offline; auth only concerns the paths that need a credential — remote scanning, `saw fix --pr` and `saw guard setup --pr`. Bare `saw auth` is `saw auth status`.",
        examples: &[
            ("saw auth", "credential + capability status"),
            ("saw auth status --json", "machine-readable; non-zero if guard PRs are denied"),
            ("saw auth app register", "register + install the App (browser flow)"),
            ("saw auth app show", "which App is configured, and how to install it"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
        ],
        subcommands: vec![status::command(), app::command()],
        subcommand_dest: "auth_cmd",
        subcommand_metavar: "<auth-command>",
        not_yet_available: false,
        ..Command::default()
    }
}
