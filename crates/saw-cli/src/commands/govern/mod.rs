//! `saw govern`: the command line it accepts.

pub mod apply;
pub mod classify;
mod install;
pub mod let_in;
pub mod placement;
pub mod prepare;
pub mod restore;
pub mod standin_program;
mod status;
pub mod trust;
mod uninstall;
pub mod verdict;

use crate::arguments::{Command, Opt};

/// Return the `govern` command.
pub fn command() -> Command {
    Command {
        name: "govern",
        help: Some("check a git/GitHub update before the open folder changes"),
        description: "Carry out an incoming update — pull, fetch, merge, rebase, checkout, switch, submodule update, pull-request checkout, repo sync, or a release or artifact download — into a holding directory saw owns, scan what arrived, and change the open folder only when the scan is clean. For the editor extension: the open folder is untouched until apply, and nothing from the incoming repository runs.",
        examples: &[
            ("saw govern prepare -h", "how to check an incoming update"),
            ("saw govern apply -h", "how to apply a checked update"),
        ],
        options: vec![
            Opt::flag(&["--json"], "json", "machine-readable output"),
        ],
        subcommands: vec![prepare::command(), apply::command(), classify::command(), verdict::command(), restore::command(), let_in::command(), trust::command(), install::command(), status::command(), uninstall::command()],
        subcommand_dest: "govern_action",
        subcommand_metavar: "<action>",
        ..Command::default()
    }
}
