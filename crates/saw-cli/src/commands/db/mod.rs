//! `saw db`: the command line it accepts.

mod status;
mod update;

use crate::arguments::{Command};

/// Return the `db` command.
pub fn command() -> Command {
    Command {
        name: "db",
        help: Some("manage the offline advisory database"),
        description: "Manage the offline advisory database — the malicious-package and CVE corpus a scan's advisory tier consults. It is cached locally and used fully offline; the download names only the ecosystem, never a package, so it cannot leak your dependency graph.",
        examples: &[
            ("saw db update", "fetch/refresh the corpus (all ecosystems)"),
            ("saw db status", "snapshot, age, counts, integrity"),
            ("saw db status --max-age-days 30", "CI gate: fail if the corpus is stale"),
        ],
        subcommands: vec![update::command(), status::command()],
        subcommand_dest: "db_command",
        subcommand_metavar: "<subcommand>",
        ..Command::default()
    }
}
