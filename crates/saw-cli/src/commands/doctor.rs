//! `saw doctor`: the command line it accepts.

use crate::arguments::{Command, Opt};
use crate::commands::shared_options;

/// Return the `doctor` command.
pub fn command() -> Command {
    Command {
        name: "doctor",
        aliases: &["d", "doc"],
        help: Some("self-check install + credentials"),
        description: "Check this install: that `saw` runs this copy, which GitHub credential it uses and whether that credential can open fix and guard pull requests, whether a saw GitHub App is set up, that saw's CI health tools are installed, and that saw can keep its records. `saw auth status` shows everything the credential can do.",
        examples: &[
            ("saw doctor", "the full self-check"),
            ("saw doctor -q", "print only the problems"),
            ("saw doctor --json", "machine-readable"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
            Opt::flag(&["-q", "--quiet"], "quiet", "print only problems"),
        ],
        not_yet_available: true,
        ..Command::default()
    }
}
