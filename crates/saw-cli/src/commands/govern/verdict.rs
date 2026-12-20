//! `saw govern verdict`: the command line it accepts, and the answer it prints for the open folder.

use saw_domains::govern::classify_document::{GOVERN_SCHEMA_VERSION, written};
use saw_domains::govern::verdict::verdict;
use saw_model::documents::govern::{GovernDocument, GovernField};
use saw_platform::env::Environment;
use saw_platform::programs::ExitCode;

use crate::arguments::{Command, Opt, Parsed};

/// Answer whether the open folder's tree is one saw let in and print the `govern` document. Gives
/// the verdict's exit.
pub fn run(parsed: &Parsed) -> ExitCode {
    let (fields, code) = verdict(parsed.text("repo").unwrap_or("."), parsed.text("config"), &Environment::from_process());
    let mut document = vec![GovernField::SchemaVersion(GOVERN_SCHEMA_VERSION)];
    document.extend(fields);
    println!("{}", written(&GovernDocument(document)));
    ExitCode::from(code)
}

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
