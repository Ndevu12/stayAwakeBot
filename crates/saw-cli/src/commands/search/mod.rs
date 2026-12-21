//! `saw search`: the command line it accepts and the commands it finds by what a person wants to do.

mod index;

use std::io::{self, Write};

use serde::Serialize;

use saw_platform::env::Environment;
use saw_ui::live_output::Typewriter;
use saw_utils::characters::is_space;
use saw_utils::json::writing::{to_string, Style};
use saw_utils::text_forms::quoted_text;

use crate::arguments::{Command, Count, Opt, Parsed, Positional};
use crate::commands::shared_options::{self, live_output_for};
use index::{Entry, INDEX};

/// Return the `search` command.
pub fn command() -> Command {
    Command {
        name: "search",
        aliases: &["se"],
        help: Some("fuzzy 'what's the command for…?'"),
        description: "Look up a command by what you want to do, across the whole command tree. Prints each matching command with a one-line summary, best match first; no match is a normal empty result, not a failure.",
        examples: &[
            ("saw search \"open a pr\"", "→ saw fix"),
            ("saw search persistence", "→ saw audit"),
            ("saw search worm -q", "just the command names"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
            Opt::flag(&["-q", "--quiet"], "quiet", "print only command names"),
        ],
        positionals: vec![Positional::new("text", Count::AtLeastOne).shown_as("TEXT")],
        ..Command::default()
    }
}

/// One command found, in the JSON output.
#[derive(Serialize)]
struct Found {
    command: &'static str,
    summary: &'static str,
}

/// Find the commands whose name, summary or words hold any of the searched words, the most words
/// held first, then by name.
fn found(searched: &str) -> Vec<&'static Entry> {
    let lowered = searched.to_lowercase();
    let words: Vec<&str> = lowered.split(is_space).filter(|word| !word.is_empty()).collect();
    let mut scored: Vec<(usize, &Entry)> = INDEX
        .iter()
        .filter_map(|entry| {
            let held = format!("{} {} {}", entry.command, entry.summary, entry.keywords).to_lowercase();
            let score = words.iter().filter(|word| held.contains(**word)).count();
            (score > 0).then_some((score, entry))
        })
        .collect();
    scored.sort_by(|(score, entry), (other_score, other)| other_score.cmp(score).then(entry.command.cmp(other.command)));
    scored.into_iter().map(|(_, entry)| entry).collect()
}

/// Print the commands the searched words find, as JSON, as names alone or with their summaries.
pub fn run(parsed: &Parsed, environment: &Environment, output_is_terminal: bool, out: &mut dyn Write) -> io::Result<u8> {
    let searched = parsed.list("text").join(" ");
    let entries = found(&searched);
    if parsed.flag("json") {
        let listed: Vec<Found> = entries.iter().map(|entry| Found { command: entry.command, summary: entry.summary }).collect();
        writeln!(out, "{}", to_string(&listed, Style::INDENTED).map_err(io::Error::other)?)?;
        return Ok(0);
    }
    let report = if entries.is_empty() {
        format!("No commands match {}. Try `saw -h` for the full list.", quoted_text(&searched))
    } else if parsed.flag("quiet") {
        entries.iter().map(|entry| entry.command).collect::<Vec<_>>().join("\n")
    } else {
        entries.iter().map(|entry| format!("{:<16}{}", entry.command, entry.summary)).collect::<Vec<_>>().join("\n")
    };
    Typewriter::new(out, live_output_for(parsed, environment, output_is_terminal)).report(&report)?;
    Ok(0)
}
