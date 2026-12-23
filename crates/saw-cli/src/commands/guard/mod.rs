//! `saw guard`: the command line it accepts, and its `check`, `setup` and `drift` runs.

mod check;
mod check_run;
mod drift;
mod drift_run;
mod run;
mod setup;
mod setup_one;
mod setup_run;
mod sweep;
mod targets;

use crate::arguments::Command;

pub use run::{run, GuardRun, SharedFetch};

/// Return the `guard` command.
pub fn command() -> Command {
    Command {
        name: "guard",
        aliases: &["gd"],
        help: Some("put saw's CI gate in a repository, and check it"),
        description: "Install and verify saw's CI gate across repos: `check` grades a repo's gate (present / SHA-pinned / current / required), `setup` installs it or bumps an existing pin, and `drift` files a tracking issue when a pin falls behind. `setup` never pushes to a default branch.",
        examples: &[
            ("saw guard check", "is this repo gated, pinned and current?"),
            ("saw guard setup --pr", "install/bump the gate via a rolling PR"),
            ("saw guard drift --org your-org", "file a drift issue per behind repo"),
        ],
        subcommands: vec![check::command(), setup::command(), drift::command()],
        subcommand_dest: "guard_command",
        subcommand_metavar: "<subcommand>",
        ..Command::default()
    }
}
