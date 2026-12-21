//! `saw mcp`: the Model Context Protocol server an editor's agent starts, answering on standard
//! input and output with the same documents `saw scan --json` and `saw audit --json` print. `saw
//! serve --stdio` answers the same questions one JSON object a line.

mod governed_update;
mod jsonrpc;
mod questions;
mod requests;
mod session;
mod tool_calls;
mod tree_identity;
mod verdicts;

use std::io::Write;
use std::path::PathBuf;

use saw_platform::env::Environment;

use crate::arguments::Parsed;

pub use questions::answer_questions;
pub use requests::serve;

/// Run a parsed `saw` command line, writing what it prints to the stream given: the exit status.
pub type CommandRun<'a> = &'a dyn Fn(&Parsed, &mut dyn Write) -> u8;

/// What `saw mcp` needs from the program that starts it.
pub struct McpRun<'a> {
    /// Runs a `saw scan` line.
    pub scan: CommandRun<'a>,
    /// Runs a `saw audit` line.
    pub audit: CommandRun<'a>,
    /// Finds the saw that checks a governed update in a holding folder.
    pub find_saw: &'a dyn Fn() -> Option<PathBuf>,
    /// The environment the home folder and saw's temporary folders are read from.
    pub environment: &'a Environment,
    /// The release saw is, named in every answer.
    pub release: &'a str,
}
