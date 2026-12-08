//! `saw harden`: the command line it accepts.

use crate::arguments::{Command, Opt};
use crate::commands::shared_options;

/// Return the `harden` command.
pub fn command() -> Command {
    Command {
        name: "harden",
        help: Some("put saw's controls in place on this machine"),
        description: "Create host-level controls on this machine. It never touches a project's dependency tree. A write is reported as in place only after it is read back; an unverifiable write is unknown, never success. It does not claim that one control protects anything else.",
        examples: &[
            ("saw harden", "create the controls, then read them back"),
            ("sudo saw harden", "the same, reaching what needs privilege"),
            ("saw harden --take-back", "remove the controls it placed"),
            ("saw harden --take-back --ide", "give back only the editor controls"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--take-back"], "take_back", "remove the controls this command placed, and nothing else"),
            Opt::flag(&["--ide"], "ide", "with --take-back: give back only the editor controls; `saw watch` leaves them until you run `saw harden` again"),
        ],
        ..Command::default()
    }
}
