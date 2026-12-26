//! `saw hook`: the command line it accepts.

pub mod arrival;
mod install;
mod keep_current;
mod kept_elsewhere;
mod kept_outcome;
pub mod install_report;
mod repair;
pub mod repair_report;
mod repositories_around;
mod run;
pub mod run_event;
mod run_push;
mod scan_policy;
pub mod show_status;
mod status;
mod telling;
mod uninstall;
pub mod uninstall_report;

use crate::arguments::{Command};

/// Return the `hook` command.
pub fn command() -> Command {
    Command {
        name: "hook",
        aliases: &["hk"],
        help: Some("scan-on-clone: auto-scan repos as they are cloned/pulled"),
        description: "Install global git hooks so a fresh clone, a pull, a branch switch or a rebase automatically scans the code that just landed and warns you before you run it. The scan is read-only and offline, uses your allowlist and never a cloned repo's own config, and can never break a git command.",
        examples: &[
            ("saw hook install", "future clones/pulls are scanned"),
            ("saw hook status", "are the hooks in place?"),
            ("saw hook uninstall", "stop scanning future clones"),
        ],
        subcommands: vec![install::command(), uninstall::command(), repair::command(), status::command(), run::command()],
        subcommand_dest: "hook_command",
        subcommand_metavar: "<subcommand>",
        ..Command::default()
    }
}
