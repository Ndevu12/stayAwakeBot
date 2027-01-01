//! `saw db`: the command line it accepts, and its run.

mod status;
mod update;

use std::io::Write;

use saw_engine::policy::advisory_update::ExportSource;
use saw_platform::env::Environment;
use saw_platform::terminal;
use saw_present::command_line::help;
use saw_utils::local_time::Now;

use crate::arguments::{Command, Parsed};

/// The exit status of a command that stopped on an exception, as main's.
const DID_NOT_RUN: u8 = 4;

/// What a `saw db` run needs from the program that starts it.
pub struct DbRun<'a> {
    /// The environment the run reads saw's folders from.
    pub environment: &'a Environment,
    /// The moment the run happens, and the local offset from UTC at it.
    pub now: Now,
    /// Where an update downloads each ecosystem's export from.
    pub exports: &'a dyn ExportSource,
    /// Whether the output stream is a terminal.
    pub output_is_terminal: bool,
    /// Whether the error stream is a terminal.
    pub error_is_terminal: bool,
}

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

/// Run a `saw db` command line: `update`, `status`, or the help of `db` when it names neither.
/// Takes the parsed line, what the run needs, and the output and error streams. Returns the exit
/// status.
pub fn run(parsed: &Parsed, needs: &DbRun, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> u8 {
    match parsed.text("db_command") {
        Some("update") => update::run(parsed, needs, out, err),
        Some("status") => status::run(parsed, needs, out, err),
        _ => {
            let _ = write!(out, "{}", help::render(&command(), "saw db", terminal::columns(needs.environment)));
            0
        }
    }
}
