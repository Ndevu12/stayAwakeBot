//! `saw search`: the command line it accepts.

use crate::arguments::{Command, Count, Opt, Positional};
use crate::commands::shared_options;

/// Return the `search` command.
pub fn command() -> Command {
    Command {
        name: "search",
        aliases: &["se"],
        help: Some("fuzzy 'what's the command for…?'"),
        description: "Look up a command by what you want to do, across the whole command tree. Prints each matching command with a one-line summary, best match first; no match is a normal empty result, not a failure.",
        examples: &[
            ("saw search \"open a pr\"", "→ saw fix"),
            ("saw search persistence", "→ saw audit"),
            ("saw search worm -q", "just the command names"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
            Opt::flag(&["-q", "--quiet"], "quiet", "print only command names"),
        ],
        positionals: vec![Positional::new("text", Count::AtLeastOne).shown_as("TEXT")],
        ..Command::default()
    }
}
