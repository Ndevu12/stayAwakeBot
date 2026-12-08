//! `saw db update`: the command line it accepts.

use crate::arguments::{Command, Opt};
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
