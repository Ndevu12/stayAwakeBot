//! Keeps a line for each run that judges the host: when it ran, which saw, the command, the names of
//! its options and its verdict. Nothing a run found is kept, and saw never reads the lines back.

use std::path::PathBuf;

use saw_platform::env::Environment;
use saw_platform::sandbox::write::{self, AtALink, Mode};
use saw_utils::json::writing::{Style, to_string};
use serde::Serialize;

/// The variable that turns the run history off when it holds any text.
pub const NO_HISTORY: &str = "SAW_NO_HISTORY";
const HISTORY_FILE: &str = "history.jsonl";
/// The most bytes the history keeps, its oldest lines going first.
const LARGEST_HISTORY: usize = 256 * 1024;

/// One run in the history.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Run {
    /// When the run started, in local time with its offset.
    pub at: String,
    /// The saw release that ran.
    pub saw: String,
    pub command: String,
    /// The names of the options given, never their values.
    pub options: Vec<String>,
    /// How many targets the run judged.
    pub targets: usize,
    pub verdict: String,
    /// How long the run took, in milliseconds.
    pub took_ms: u64,
}

/// Name the file the history is kept in.
pub fn history_file(environment: &Environment) -> PathBuf {
    environment.xdg_state_home().join("saw").join(HISTORY_FILE)
}

/// Tell whether the operator turned the history off.
pub fn history_off(environment: &Environment) -> bool {
    environment.get(NO_HISTORY).is_some_and(|value| !value.is_empty())
}

/// Add a run to the history, dropping its oldest lines past the largest size. Gives nothing once
/// it is written or when the history is off, else why it was not written.
pub fn add_run(environment: &Environment, run: &Run) -> Result<(), String> {
    if history_off(environment) {
        return Ok(());
    }
    let file = history_file(environment);
    let folder = file.parent().unwrap_or(&file).to_path_buf();
    write::make_folder(&folder, Some(0o700)).map_err(|error| error.to_string())?;
    let line = to_string(run, Style::COMPACT).map_err(|error| error.to_string())?;
    let held = match write::read_back(&file, LARGEST_HISTORY as u64, AtALink::Refuse) {
        Some(held) => held,
        None if std::fs::symlink_metadata(&file).is_err() => Vec::new(),
        None => return Err("the file at its name could not be read".to_string()),
    };
    let kept = newest_lines(&held, &line);
    write::replace(&file, &kept, Mode::Set(0o600), AtALink::Refuse).map_err(|error| error.to_string())
}

/// Give the held lines with a new one after them, the oldest dropped until they fit the largest size.
fn newest_lines(held: &[u8], line: &str) -> Vec<u8> {
    let mut lines: Vec<&[u8]> = held.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()).collect();
    lines.push(line.as_bytes());
    let mut size: usize = lines.iter().map(|line| line.len() + 1).sum();
    let mut first = 0;
    while size > LARGEST_HISTORY && first + 1 < lines.len() {
        size -= lines[first].len() + 1;
        first += 1;
    }
    lines[first..].iter().flat_map(|line| line.iter().copied().chain([b'\n'])).collect()
}
