//! `saw db update`: the command line it accepts, and its run.

use std::io::Write;
use std::path::Path;

use saw_engine::policy::advisory_cache::{advisory_cache_folder, folder_text};
use saw_engine::policy::advisory_update::{ExportSource, Raised, retry_helps, update_advisory_cache, update_exit_status, update_verdict};
use saw_present::advisory_database::{did_not_complete, update_report, update_stopped};
use saw_present::advisory_update_json::{UpdateAsked, update_json};
use saw_ui::live_output::{SpinnerLabel, show_labelled_spinner_while};

use super::{DID_NOT_RUN, DbRun};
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
            ("saw db update --json", "what the update did, for a program to read"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::repeated(&["-e", "--ecosystem"], "ecosystems", Some("ECO"), "limit to an ecosystem (repeatable); default: all supported").no_list_unless_given(),
            Opt::value(&["--cache-dir"], "cache_dir", None, "advisory cache location (default: ~/.cache/saw/advisories)"),
            Opt::flag(&["--json"], "json", "machine-readable output"),
        ],
        ..Command::default()
    }
}

/// Names beside the spinner the ecosystem whose advisories are on their way.
struct NamedBesideTheSpinner<'a> {
    exports: &'a dyn ExportSource,
    label: &'a SpinnerLabel,
}

impl ExportSource for NamedBesideTheSpinner<'_> {
    fn save_export(&self, bucket: &str, archive_path: &Path) -> Result<(), Raised> {
        self.label.say(&format!("updating {bucket} advisories…"));
        self.exports.save_export(bucket, archive_path)
    }
}

/// Update the advisory database. Takes the parsed line, what the run needs, and the output and
/// error streams. Returns the exit status.
pub fn run(parsed: &Parsed, needs: &DbRun, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> u8 {
    let named = parsed.text("cache_dir").filter(|named| !named.is_empty());
    let folder = advisory_cache_folder(needs.environment, named);
    let label = SpinnerLabel::new("updating the advisories…");
    let exports = NamedBesideTheSpinner { exports: needs.exports, label: &label };
    let live = shared_options::live_output_for(parsed, needs.environment, needs.error_is_terminal);
    let outcome = show_labelled_spinner_while(&label, err, live, || update_advisory_cache(parsed.list("ecosystems"), &folder, &exports, &needs.now));
    let shown = named.map_or_else(|| folder_text(&folder), String::from);
    if let Some(stop) = &outcome.stop {
        let _ = writeln!(err, "{}", update_stopped(&stop.stopped));
    }
    if parsed.flag("json") {
        let asked = UpdateAsked { ecosystems: parsed.list("ecosystems"), named_folder: named };
        match update_json(&outcome, &shown, asked, update_verdict(&outcome), retry_helps(&outcome)) {
            Ok(document) => {
                let _ = write!(out, "{document}");
            }
            Err(error) => {
                let _ = writeln!(err, "{}", did_not_complete("db", "TypeError", &error));
                return DID_NOT_RUN;
            }
        }
    } else if outcome.stop.is_none() {
        let _ = shared_options::typed_out(parsed, needs.environment, needs.output_is_terminal, out).line(&update_report(&outcome.written, &shown));
    }
    update_exit_status(&outcome)
}
