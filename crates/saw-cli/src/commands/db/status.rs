//! `saw db status`: the command line it accepts.

use crate::arguments::{Command, Opt};
use crate::arguments::value_types::whole_number;
use crate::commands::shared_options;

/// Return the `db status` command.
pub fn command() -> Command {
    Command {
        name: "status",
        help: Some("show the advisory DB's snapshot, age, counts and integrity"),
        description: "Report the offline advisory cache: snapshot fingerprint, age, per-ecosystem counts, and a content-hash integrity check. Exits non-zero if the DB is absent, fails integrity, is older than --max-age-days, or doesn't match --require-snapshot — so CI can pin a reproducible DB.",
        examples: &[
            ("saw db status", "snapshot, age, counts, integrity"),
            ("saw db status --max-age-days 30", "CI gate: fail if it is stale"),
            ("saw db status --require-snapshot DIGEST", "pin a reproducible DB"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::value(&["--cache-dir"], "cache_dir", None, "advisory cache location"),
            Opt::value(&["--require-snapshot"], "require_snapshot", Some("DIGEST"), "exit non-zero unless the DB's snapshot equals DIGEST (pin for reproducible CI)"),
            Opt::value(&["--max-age-days"], "max_age_days", Some("N"), "exit non-zero if the DB is older than N days").converting(whole_number),
        ],
        ..Command::default()
    }
}
