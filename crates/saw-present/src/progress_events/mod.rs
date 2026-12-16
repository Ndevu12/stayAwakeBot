//! The progress a program can read: one JSON object per line, written while a run works, as main's
//! `progress_events` writes it.

mod pace;
mod step_names;

pub use pace::{HEARTBEAT, Pace, budget_seconds, estimate_seconds, with_heartbeat};
pub use step_names::{step_id, without_ellipsis};

use std::io::{self, Write};
use std::sync::Mutex;

use saw_model::events::progress::ProgressEvent;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::writing::{Style, to_string};
use saw_utils::safe_text::plain;

const LONGEST_SHOWN: usize = 200;

/// Where a step or target sits in the run, when the caller knows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StepAt {
    pub index: Option<u64>,
    pub of: Option<u64>,
}

/// How much work a target holds and how long saw expects it to take, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetPlan {
    pub files: u64,
    pub bytes: u64,
    pub commits: u64,
    pub workers: u64,
    pub estimate_seconds: u64,
    pub budget_seconds: u64,
}

struct Writing<'o> {
    out: &'o mut (dyn Write + Send),
    started: bool,
    finished: bool,
}

/// One run's progress events. Silent when the run asked for none.
pub struct ProgressEvents<'o> {
    command: String,
    writing: Option<Mutex<Writing<'o>>>,
}

fn shown(text: &SurrogateText) -> String {
    plain(text, LONGEST_SHOWN)
}

impl<'o> ProgressEvents<'o> {
    /// Make a run's progress events. Takes the command's name, whether the run asked for them, and
    /// where they are written. Returns them.
    pub fn new(command: &str, enabled: bool, out: &'o mut (dyn Write + Send)) -> ProgressEvents<'o> {
        let writing = enabled.then(|| Mutex::new(Writing { out, started: false, finished: false }));
        ProgressEvents { command: command.to_string(), writing }
    }

    /// Make the progress events of a run that asked for none. Returns them.
    pub fn silent() -> ProgressEvents<'o> {
        ProgressEvents { command: String::new(), writing: None }
    }

    /// Tell whether the run asked for progress events. Returns the answer.
    pub fn enabled(&self) -> bool {
        self.writing.is_some()
    }

    /// Say the run began. Takes how many steps it will report, when that is known. A second call is
    /// ignored. Returns the error writing it met.
    pub fn start(&self, steps: Option<u64>) -> io::Result<()> {
        self.with_writing(|writing| {
            if writing.started {
                return Ok(());
            }
            writing.started = true;
            emit(writing, &ProgressEvent::Start { command: self.command.clone(), steps })
        })
    }

    /// Say which step is underway. Takes its name, the words a person sees, and where it sits in the
    /// run. Writes nothing when the words are blank. Returns the error writing it met.
    pub fn step(&self, step: &str, label: &str, at: StepAt) -> io::Result<()> {
        let label = shown(&SurrogateText::from(without_ellipsis(label)));
        if label.is_empty() {
            return Ok(());
        }
        let event = ProgressEvent::Step { id: step_id(step), label, index: at.index, of: at.of };
        self.with_writing(|writing| emit(writing, &event))
    }

    /// Say which repository or path is underway. Takes the path and where it sits in the run. Writes
    /// nothing when the path is blank. Returns the error writing it met.
    pub fn target(&self, path: &SurrogateText, at: StepAt) -> io::Result<()> {
        let path = shown(path);
        if path.is_empty() {
            return Ok(());
        }
        self.with_writing(|writing| emit(writing, &ProgressEvent::Target { path, index: at.index, of: at.of }))
    }

    /// Say how much work a target holds and how long saw expects it to take. Takes the target and
    /// its plan. Returns the error writing it met.
    pub fn plan(&self, target: &SurrogateText, plan: TargetPlan) -> io::Result<()> {
        let event = ProgressEvent::Plan {
            target: shown(target),
            files: plan.files,
            bytes: plan.bytes,
            commits: plan.commits,
            workers: plan.workers,
            estimate_seconds: plan.estimate_seconds,
            budget_seconds: plan.budget_seconds,
        };
        self.with_writing(|writing| emit(writing, &event))
    }

    /// Say how far a target has come. Takes the target, the phase, how much of it is done when that
    /// is known, and its total. Returns the error writing it met.
    pub fn progress(&self, target: &SurrogateText, phase: &str, done: Option<u64>, total: u64) -> io::Result<()> {
        let event = ProgressEvent::Progress { target: shown(target), phase: phase.to_string(), total, done };
        self.with_writing(|writing| emit(writing, &event))
    }

    /// Say the run finished, first saying it began when it never did. Takes the status the command
    /// returns. A second call is ignored. Returns the error writing it met.
    pub fn done(&self, code: i64) -> io::Result<()> {
        self.with_writing(|writing| {
            if writing.finished {
                return Ok(());
            }
            if !writing.started {
                writing.started = true;
                emit(writing, &ProgressEvent::Start { command: self.command.clone(), steps: None })?;
            }
            writing.finished = true;
            emit(writing, &ProgressEvent::Done { exit: code })
        })
    }

    fn with_writing(&self, write: impl FnOnce(&mut Writing<'o>) -> io::Result<()>) -> io::Result<()> {
        match &self.writing {
            Some(writing) => write(&mut writing.lock().unwrap_or_else(|poisoned| poisoned.into_inner())),
            None => Ok(()),
        }
    }
}

fn emit(writing: &mut Writing<'_>, event: &ProgressEvent) -> io::Result<()> {
    let line = to_string(event, Style::LINE).map_err(io::Error::other)?;
    writing.out.write_all(format!("{line}\n").as_bytes())?;
    writing.out.flush()
}

struct FinishWhenDropped<'e, 'o> {
    events: &'e ProgressEvents<'o>,
    code: i64,
}

impl Drop for FinishWhenDropped<'_, '_> {
    fn drop(&mut self) {
        let _ = self.events.done(self.code);
    }
}

/// Run a command's work while its progress events are published, and say it finished whatever way
/// the work ends. Takes the command's name, whether events are on, where they are written, the
/// status to report when the work fails or panics, and the work. Returns what the work returns.
pub fn covering<E>(
    command: &str,
    enabled: bool,
    out: &mut (dyn Write + Send),
    unfinished: u8,
    work: impl FnOnce(&ProgressEvents<'_>) -> Result<u8, E>,
) -> Result<u8, E> {
    let events = ProgressEvents::new(command, enabled, out);
    let mut finish = FinishWhenDropped { events: &events, code: i64::from(unfinished) };
    let outcome = work(&events);
    if let Ok(code) = &outcome {
        finish.code = i64::from(*code);
    }
    drop(finish);
    outcome
}
