//! `saw auth app`: the command line it accepts.

mod register;
mod show;

use crate::arguments::{Command};

/// Return the `auth app` command.
pub fn command() -> Command {
    Command {
        name: "app",
        help: Some("manage the operator-managed StayAwakeBot GitHub App"),
        description: "Manage the operator-managed StayAwakeBot GitHub App — the recommended credential for acting across many repos and accounts, since its per-account installation tokens are scoped and revocable. Token signing is built in, so there is no crypto extra to install. You own the registration and the credentials.",
        examples: &[
            ("saw auth app register", "register + install it (browser flow)"),
            ("saw auth app show", "is one configured, and where?"),
        ],
        subcommands: vec![register::command(), show::command()],
        subcommand_dest: "app_cmd",
        subcommand_metavar: "<app-command>",
        ..Command::default()
    }
}
