//! `saw govern let-in`: the command line it accepts.

use crate::arguments::{Command, Opt};

/// Return the `govern let-in` command.
pub fn command() -> Command {
    Command {
        name: "let-in",
        help: Some("review an update saw held where no one could be asked, and let it in"),
        description: "Run again, in this terminal, the command whose update saw held where no one could be asked. saw checks it again and asks you whether to let it in: yes for a suspicious update, the folder's name for an infected one. It needs a person at a terminal.",
        examples: &[
            ("saw govern let-in", "review the update held here"),
            ("saw govern let-in --repo ~/code/app", "review one held for another folder"),
        ],
        options: vec![
            Opt::value(&["--repo"], "repo", None, "any folder in the repository the update was held for").defaulting_to("."),
        ],
        ..Command::default()
    }
}
