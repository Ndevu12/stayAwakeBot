//! `saw watch`: the command line it accepts.

pub mod in_place;
pub mod keep_going;
pub mod on_this_machine;
pub mod pass;
pub mod reminder;
pub mod teller;
mod run;
mod status;
mod stop;

use crate::arguments::{Command};
use crate::commands::shared_options;

/// Return the `watch` command.
pub fn command() -> Command {
    Command {
        name: "watch",
        help: Some("put `saw watch` in place; it ends code saw has identified"),
        description: "Put `saw watch` in place. From then on, and after every login, it looks at what is running and ends code saw has identified. It never asks for a password; what it will not end is left for `saw harden`, which runs with you present. It stays in place until you take it back with `saw watch stop`.",
        examples: &[
            ("saw watch", "put saw watch in place"),
            ("saw watch status", "say whether saw watch is in place"),
            ("saw watch stop", "take saw watch back"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
        ],
        subcommands: vec![stop::command(), status::command(), run::command()],
        subcommand_dest: "watch_command",
        subcommand_metavar: "<subcommand>",
        ..Command::default()
    }
}
