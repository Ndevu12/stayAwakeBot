//! `saw serve`: the command line it accepts.

use crate::arguments::{Command, Opt};

/// Return the `serve` command.
pub fn command() -> Command {
    Command {
        name: "serve",
        help: Some("stay running and answer scan and audit questions"),
        description: "Stay running and answer a scan, a scan of named files, a verdict, and an audit. The answers are the same JSON documents as saw scan --json and saw audit --json. A later question about a folder that has not changed reuses that result. A question that does not finish is not verified. This does not change files.",
        examples: &[
            ("saw serve --stdio", "for an editor that keeps one saw running"),
        ],
        options: vec![
            Opt::flag(&["--stdio"], "stdio", "answer on standard input and output"),
        ],
        ..Command::default()
    }
}
