//! The commands saw accepts, in the order its help lists them.

pub mod scan;
pub mod shared_options;

use crate::arguments::{Command, Opt};

/// Return the root `saw` command with every command it carries.
pub fn root() -> Command {
    Command {
        name: "saw",
        aliases: &[],
        help: "",
        description: "StayAwakeBot sentinel toolkit — local supply-chain worm hunter.",
        examples: &[
            ("saw scan", "this repository, its lockfiles and installs"),
            ("saw fix --pr", "remove what it confirms; open the fix as a PR"),
            ("saw audit", "this machine; ends with the rotation verdict"),
            ("saw harden", "protections on this machine, each checked"),
            ("saw guard setup --pr", "the CI gate that blocks an infected merge"),
            ("saw <command> -h", "what a command is for, with examples"),
        ],
        options: vec![Opt::flag(None, "--version", "version", "show program's version number and exit")],
        positionals: Vec::new(),
        subcommands: vec![scan::command()],
        subcommand_dest: "command",
    }
}
