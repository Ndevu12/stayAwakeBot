//! `saw govern verdict`: the command line it accepts.

use crate::arguments::{Command, Opt};

/// Return the `govern verdict` command.
pub fn command() -> Command {
    Command {
        name: "verdict",
        help: Some("say whether the open folder's tree is one saw let in"),
        description: "Answer whether the folder's current tree is one saw let in — scanned clean by a hook, or applied by govern with the tree still matching — or a change that came in another way. It reads what saw already recorded; it does not scan again or change anything.",
        examples: &[
            ("saw govern verdict --repo . --json", "ask about the open folder"),
        ],
        options: vec![
            Opt::flag(&["--json"], "json", "machine-readable output"),
            Opt::value(&["--repo"], "repo", None, "the open folder").required(),
            Opt::value(&["-c", "--config"], "config", None, "your config, never the repository's"),
        ],
        ..Command::default()
    }
}
