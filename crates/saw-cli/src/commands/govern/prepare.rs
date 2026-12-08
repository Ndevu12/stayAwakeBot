//! `saw govern prepare`: the command line it accepts.

use crate::arguments::{Command, Count, Opt, Positional};
use crate::commands::shared_options;

/// Return the `govern prepare` command.
pub fn command() -> Command {
    Command {
        name: "prepare",
        help: Some("carry an incoming update into the holding directory and scan it"),
        description: "Carry out the incoming command so its result exists only in the holding directory, scan what arrived with the operator's allowlist, and print the verdict. The open folder is not changed, and nothing from the incoming repository runs.",
        examples: &[
            ("saw govern prepare --repo . --into D --tool git -- pull", "check a pull"),
        ],
        options: vec![
            Opt::flag(&["--json"], "json", "machine-readable output"),
            Opt::value(&["--repo"], "repo", None, "the open folder").required(),
            Opt::value(&["--into"], "into", None, "the holding directory saw owns").required(),
            Opt::value(&["--tool"], "tool", None, "which tool the command is").choosing(&["gh", "git"]).required(),
            Opt::value(&["-c", "--config"], "config", None, "your config, never the repository's"),
            Opt::flag(&["--brings-no-files"], "brings_no_files", "the stand-in reads the command as one that brings no files"),
            Opt::flag(&["--no-one-to-ask"], "no_one_to_ask", "the command ran where no one can be asked: a held update's command is kept for saw govern let-in"),
            shared_options::progress(),
            shared_options::deadline("stop the check after SECONDS; an unfinished check is left to the user to decide"),
        ],
        positionals: vec![Positional::new("args", Count::Rest).explained("the operator's arguments, after --")],
        ..Command::default()
    }
}
