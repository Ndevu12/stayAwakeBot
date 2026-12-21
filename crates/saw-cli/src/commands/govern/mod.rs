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

use saw_domains::govern::classify_document::{GOVERN_SCHEMA_VERSION, written};
use saw_model::documents::govern::{GovernDocument, GovernField};
use saw_platform::programs::ExitCode;

use crate::arguments::{Command, Opt, Parsed};

/// The `saw govern` actions the stand-in carries out by its own name.
const PLACEMENT_ACTIONS: [&str; 3] = ["install", "status", "uninstall"];

/// What a `saw govern` action answered: the document it prints, none when it prints none, and its
/// exit code.
pub struct Answered {
    pub document: Option<GovernDocument>,
    pub code: u8,
}

impl Answered {
    /// Make the answer whose document holds these fields after the schema version.
    pub fn of(fields: Vec<GovernField>, code: u8) -> Answered {
        let mut document = vec![GovernField::SchemaVersion(GOVERN_SCHEMA_VERSION)];
        document.extend(fields);
        Answered { document: Some(GovernDocument(document)), code }
    }

    /// Print the document on one line. Gives the exit code.
    pub fn printed(self) -> ExitCode {
        if let Some(document) = &self.document {
            println!("{}", written(document));
        }
        ExitCode::from(self.code)
    }
}

/// Run a `saw govern` action this build carries out on this process's streams, none for one it
/// does not.
pub fn run(parsed: &Parsed) -> Option<ExitCode> {
    match parsed.text("govern_action")? {
        "let-in" => Some(let_in::run(parsed)),
        "prepare" => Some(prepare::run(parsed)),
        "apply" => Some(apply::run(parsed)),
        "verdict" => Some(verdict::run(parsed)),
        "restore" => Some(restore::run(parsed)),
        "trust" => Some(trust::run(parsed)),
        action if PLACEMENT_ACTIONS.contains(&action) => Some(placement::run(action)),
        _ => None,
    }
}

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
