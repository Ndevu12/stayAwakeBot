//! Adds a run that judges the host to the run history at its end, and names a history it could not
//! write on the error stream, leaving what the run answers unchanged.

use std::cell::RefCell;
use std::io::Write;
use std::time::Instant;

use saw_domains::run_history::{Run, add_run, history_file};
use saw_model::release::RELEASE;
use saw_platform::clock;
use saw_platform::env::Environment;
use saw_present::command_line::Command;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::iso_text;

use crate::arguments::Parsed;
use crate::commands::{self, command_at};
use crate::in_process::command_name;

const NOT_FINISHED: &str = "not finished";

/// A run under way: when it started, the options it was given and the verdict it reached.
pub struct RunUnderWay {
    command: String,
    options: Vec<String>,
    at: String,
    started: Instant,
    heard: RefCell<Option<(String, usize)>>,
}

impl RunUnderWay {
    /// Start timing a command run with these words.
    pub fn start(command: &str, options: Vec<String>) -> RunUnderWay {
        let at = clock::now().map(|now| iso_text(&now)).unwrap_or_default();
        RunUnderWay { command: command.to_string(), options, at, started: Instant::now(), heard: RefCell::new(None) }
    }

    /// Hear the verdict the run reached and how many targets it judged.
    pub fn hear(&self, verdict: &str, targets: usize) {
        *self.heard.borrow_mut() = Some((verdict.to_string(), targets));
    }

    /// Add the run to the history, telling the error stream when it could not be added.
    pub fn record(self, environment: &Environment, err: &mut dyn Write) {
        let (verdict, targets) = self.heard.take().unwrap_or_else(|| (NOT_FINISHED.to_string(), 0));
        let took_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let run = Run { at: self.at, saw: RELEASE.to_string(), command: self.command, options: self.options, targets, verdict, took_ms };
        if let Err(why) = add_run(environment, &run) {
            let _ = writeln!(err, "saw: this run was not added to the run history at {}: {why}", history_file(environment).display());
        }
    }
}

/// Run a command line, giving the run a way to tell its verdict, and add it to the run history once
/// it ends. Gives its exit status.
pub fn recorded(parsed: &Parsed, argv: &[SurrogateText], run: impl FnOnce(&dyn Fn(&str, usize)) -> u8) -> u8 {
    let root = commands::root();
    let (command, _) = command_at(&root, &parsed.command);
    let under_way = RunUnderWay::start(command_name(parsed), options_given(&command, &root, argv));
    let status = run(&|verdict, targets| under_way.hear(verdict, targets));
    under_way.record(&Environment::from_process(), &mut std::io::stderr());
    status
}

/// List the options a command line gave, by the names the command and saw itself take, in the
/// order given and once each. A value is never listed.
pub fn options_given(command: &Command, root: &Command, argv: &[SurrogateText]) -> Vec<String> {
    let names: Vec<&str> = command.options.iter().chain(&root.options).flat_map(|option| option.names.iter().copied()).collect();
    let mut given: Vec<String> = Vec::new();
    for word in argv.iter().filter_map(SurrogateText::as_str) {
        if word == "--" {
            break;
        }
        let name = if word.starts_with("--") { word.split_once('=').map_or(word, |(name, _)| name) } else { word };
        if names.contains(&name) && !given.iter().any(|seen| seen == name) {
            given.push(name.to_string());
        }
    }
    given
}
