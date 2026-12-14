//! `saw db update`: the command line it accepts, and its run.

use std::io::Write;

use saw_engine::policy::advisory_cache::{advisory_cache_folder, folder_text};
use saw_engine::policy::advisory_update::{stopped_exit_status, update_advisory_cache};
use saw_present::advisory_database::{update_report, update_stopped};

use super::DbRun;
use crate::arguments::{Command, Opt, Parsed};
use crate::commands::shared_options;

/// Return the `db update` command.
pub fn command() -> Command {
    Command {
        name: "update",
        help: Some("download/refresh the offline malicious-package advisory DB"),
        description: "Fetch the OSV malicious-package corpus (OpenSSF / GitHub Advisories / OSV.dev) into the local cache. Names only the ecosystem — never your packages.",
        examples: &[
            ("saw db update", "every supported ecosystem"),
            ("saw db update -e npm -e pypi", "just npm + PyPI"),
            ("saw db update --cache-dir ./advisories", "into a specific cache"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::repeated(&["-e", "--ecosystem"], "ecosystems", Some("ECO"), "limit to an ecosystem (repeatable); default: all supported").no_list_unless_given(),
            Opt::value(&["--cache-dir"], "cache_dir", None, "advisory cache location (default: ~/.cache/saw/advisories)"),
        ],
        ..Command::default()
    }
}

/// Update the advisory database. Takes the parsed line, what the run needs, and the output and
/// error streams. Returns the exit status.
pub fn run(parsed: &Parsed, needs: &DbRun, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let named = parsed.text("cache_dir").filter(|named| !named.is_empty());
    let folder = advisory_cache_folder(needs.environment, named);
    match update_advisory_cache(parsed.list("ecosystems"), &folder, needs.exports, &needs.now) {
        Ok(updated) => {
            let shown = named.map_or_else(|| folder_text(&folder), String::from);
            let _ = writeln!(out, "{}", update_report(&updated, &shown));
            0
        }
        Err(stopped) => {
            let _ = writeln!(err, "{}", update_stopped(&stopped));
            stopped_exit_status(&stopped)
        }
    }
}
