//! The commands saw accepts, in the order its help lists them.

pub mod audit;
pub mod auth;
pub mod capabilities;
pub mod completion;
pub mod db;
pub mod discard;
pub mod doctor;
pub mod fix;
pub mod govern;
pub mod guard;
pub mod harden;
pub mod hook;
pub mod intro;
pub mod mcp;
pub mod remote_sweep;
pub mod remote_targets;
pub mod scan;
pub mod search;
pub mod serve;
pub mod shared_options;
pub mod watch;

use crate::arguments::{Command, Opt};

/// Return the root `saw` command with every command it carries.
pub fn root() -> Command {
    Command {
        name: "saw",
        aliases: &[],
        description: "StayAwakeBot sentinel toolkit — local supply-chain worm hunter.",
        examples: &[
            ("saw scan", "this repository, its lockfiles and installs"),
            ("saw fix --pr", "remove what it confirms; open the fix as a PR"),
            ("saw audit", "this machine; ends with the rotation verdict"),
            ("saw harden", "protections on this machine, each checked"),
            ("saw guard setup --pr", "the CI gate that blocks an infected merge"),
            ("saw <command> -h", "what a command is for, with examples"),
        ],
        options: vec![Opt::flag(&["--version"], "version", "show program's version number and exit")],
        subcommands: vec![scan::command(), fix::command(), discard::command(), audit::command(), harden::command(), watch::command(), guard::command(), govern::command(), hook::command(), auth::command(), search::command(), intro::command(), db::command(), doctor::command(), serve::command(), mcp::command(), capabilities::command(), completion::command()],
        subcommand_dest: "command",
        subcommand_metavar: "<command>",
        ..Command::default()
    }
}

/// Return the root `saw` command with only the commands this build runs.
pub fn root_this_build_runs() -> Command {
    let mut root = root();
    root.subcommands.retain(|command| !command.not_yet_available);
    root
}

/// Find the command a command line named. Takes the root command and the command words as typed.
/// Returns the command and its program name as its usage shows it.
pub fn command_at(root: &Command, path: &[String]) -> (Command, String) {
    let mut command = root.clone();
    let mut prog = String::from("saw");
    for word in path {
        let Some(sub) = command.subcommands.iter().find(|sub| sub.is_named(word)).cloned() else { break };
        prog = format!("{prog} {}", sub.name);
        command = sub;
    }
    (command, prog)
}
