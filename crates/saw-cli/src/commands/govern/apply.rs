//! `saw govern apply`: the command line it accepts, and the apply it runs for one checked update.

use saw_domains::govern::apply::{ApplyRequest, apply};
use saw_platform::env::Environment;
use saw_platform::programs::ExitCode;

use super::Answered;
use crate::arguments::{Command, Opt, Parsed};
use crate::commands::shared_options;

/// Write one checked update into the open folder and print the `govern` document. Gives apply's exit.
pub fn run(parsed: &Parsed) -> ExitCode {
    answered(parsed).printed()
}

/// Write one checked update into the open folder. Gives the `govern` document and apply's exit.
pub fn answered(parsed: &Parsed) -> Answered {
    let request = ApplyRequest {
        repo: parsed.text("repo").unwrap_or("."),
        into: parsed.text("into").unwrap_or_default(),
        accept: parsed.text("accept"),
        confirm: parsed.text("confirm"),
        expect: parsed.text("expect"),
    };
    let (fields, code) = apply(&request, &Environment::from_process());
    Answered::of(fields, code)
}

/// Return the `govern apply` command.
pub fn command() -> Command {
    Command {
        name: "apply",
        help: Some("make the open folder match the scanned tree"),
        description: "Make the open folder match the tree prepare scanned in the holding directory, without fetching again. Call this only after a clean or residue verdict; the operator's uncommitted work is kept, or the open folder is not changed. An update that stops for conflicts is brought in with them left to resolve.",
        examples: &[
            ("saw govern apply --repo . --into D", "apply the checked tree"),
        ],
        options: vec![
            Opt::flag(&["--json"], "json", "machine-readable output"),
            Opt::value(&["--repo"], "repo", None, "the open folder").required(),
            Opt::value(&["--into"], "into", None, "the holding directory saw owns").required(),
            Opt::value(&["--accept"], "accept", Some("COMMIT"), "let in an update saw held, after you reviewed it: the commit it checked"),
            Opt::value(&["--confirm"], "confirm", Some("FOLDER"), "for an infected update, the open folder's name, typed by you"),
            Opt::value(&["--expect"], "expect", Some("STATE_ID"), "apply only the update whose check gave this state_id"),
            shared_options::progress(),
        ],
        ..Command::default()
    }
}
