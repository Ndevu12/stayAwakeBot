//! `saw serve`: the command line it accepts, and the scan and audit questions it answers on standard
//! input and output while it stays running.

use std::io::{BufRead, Write};

use crate::arguments::{Command, Opt, Parsed};
use crate::mcp::{answer_questions, McpRun};

const NOT_ASKED: u8 = 2;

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

/// Answer each question on the input until it closes, or say a command line without `--stdio` is
/// not answered.
pub fn run(parsed: &Parsed, needs: &McpRun, input: &mut dyn BufRead, output: &mut dyn Write, err: &mut dyn Write) -> u8 {
    if !parsed.flag("stdio") {
        let _ = writeln!(err, "saw serve answers on its standard input. Pass --stdio. The answer is not verified.");
        return NOT_ASKED;
    }
    answer_questions(needs, input, output)
}
