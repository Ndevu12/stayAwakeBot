//! `saw govern restore`: the command line it accepts, and the answer it prints for the open folder.

use saw_domains::govern::classify_document::{GOVERN_SCHEMA_VERSION, written};
use saw_domains::govern::restore::restore;
use saw_model::documents::govern::{GovernDocument, GovernField};
use saw_platform::env::Environment;
use saw_platform::programs::ExitCode;

use crate::arguments::{Command, Opt, Parsed};

/// Put the open folder back on the tree saw let in and print the `govern` document. Gives the
/// answer's exit.
pub fn run(parsed: &Parsed) -> ExitCode {
    let (fields, code) = restore(parsed.text("repo").unwrap_or("."), parsed.text("config"), &Environment::from_process());
    let mut document = vec![GovernField::SchemaVersion(GOVERN_SCHEMA_VERSION)];
    document.extend(fields);
    println!("{}", written(&GovernDocument(document)));
    ExitCode::from(code)
}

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
