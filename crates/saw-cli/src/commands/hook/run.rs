//! `saw hook run`: the command line it accepts.

use crate::arguments::{Command, Count, Opt, Positional};
use crate::commands::shared_options;

/// Return the `hook run` command.
pub fn command() -> Command {
    Command {
        name: "run",
        options: vec![
            Opt::value(&["-c", "--config"], "config", None, "").naming_a_path(),
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--from-settings"], "from_settings", "").hidden(),
        ],
        positionals: vec![Positional::new("event", Count::One), Positional::new("args", Count::Rest).naming_paths()],
        ..Command::default()
    }
}
