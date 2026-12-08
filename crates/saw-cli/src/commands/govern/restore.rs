//! `saw govern restore`: the command line it accepts.

use crate::arguments::{Command, Opt};

/// Return the `govern restore` command.
pub fn command() -> Command {
    Command {
        name: "restore",
        help: Some("put the open folder back on the tree saw let in"),
        description: "Put the open folder back on the commit saw let in, keeping your uncommitted work. The branch moves to that commit, so HEAD is not left detached. Nothing is fetched. Call this after a verdict that the tree is not one saw let in.",
        examples: &[
            ("saw govern restore --repo . --json", "put the open folder back"),
        ],
        options: vec![
            Opt::flag(&["--json"], "json", "machine-readable output"),
            Opt::value(&["--repo"], "repo", None, "the open folder").required(),
            Opt::value(&["-c", "--config"], "config", None, "your config, never the repository's"),
        ],
        ..Command::default()
    }
}
