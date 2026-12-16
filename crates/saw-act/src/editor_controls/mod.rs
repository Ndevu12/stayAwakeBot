//! Puts the editor controls of `saw harden` in place and gives them back, each write read back and recorded.

mod landing;
mod plan;
mod put_back;
mod record;
mod settle;

use std::fmt;
use std::io;
use std::path::PathBuf;

use saw_model::editor_controls::{EditorsCorrected, EditorsTakenBack};
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::{self, AtALink, Mode};
use saw_utils::patterns::PatternError;

pub use plan::{plan, Planned, Skipped, SkipReason};

/// One editor on this machine and the settings file its controls live in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorHere {
    pub name: String,
    pub settings: PathBuf,
}

/// The setting that answers one editor finding: one literal, or a table's dangerous entries turned off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Correction {
    pub key: String,
    pub correct: Option<String>,
    pub turns_off_entries: bool,
}

/// What the editor check knows of editor settings, given by the caller that holds the check.
pub trait EditorRules {
    /// List the editors on this machine whose settings the check grades.
    fn editors(&self) -> Vec<EditorHere>;
    /// Grade one editor's settings text, naming each finding by its id.
    fn findings(&self, text: &str, name: &str) -> Result<Vec<String>, PatternError>;
    /// Find the setting that answers a finding, none for a finding no setting answers.
    fn correction_for(&self, finding: &str) -> Option<Correction>;
    /// Tell whether the settings let chat and agent tools run every terminal command unasked.
    fn approves_every_command(&self, text: &str) -> Result<bool, PatternError>;
    /// List the terminal commands the settings approve by name.
    fn approved_commands(&self, text: &str) -> Result<Vec<String>, PatternError>;
    /// List the catch-all, then the risky, terminal commands the settings approve.
    fn dangerous_commands(&self, text: &str) -> Result<Vec<String>, PatternError>;
}

/// Why a pass over the editor controls stopped before it finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassStopped(pub String);

impl fmt::Display for PassStopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl From<PatternError> for PassStopped {
    fn from(error: PatternError) -> Self {
        PassStopped(error.to_string())
    }
}

/// Put the editor controls in place and take away the note that they were given back.
pub fn put_in_place(rules: &dyn EditorRules, stores: &Stores) -> Result<EditorsCorrected, PassStopped> {
    match write::remove_file(&stores.editor_controls_given_back()) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(PassStopped(error.to_string())),
        _ => {}
    }
    settle::settle(rules, &stores.editor_changes())
}

/// Put back every editor setting saw changed that had a value before it, keeping what it added.
pub fn take_back(stores: &Stores) -> Result<EditorsTakenBack, PassStopped> {
    put_back::take_back(&stores.editor_changes())
}

/// Take the editor controls back and note that they were given back.
pub fn give_back(stores: &Stores) -> Result<EditorsTakenBack, PassStopped> {
    let mut back = take_back(stores)?;
    if back.done() && write::replace(&stores.editor_controls_given_back(), b"given back\n", Mode::Set(0o600), AtALink::Refuse).is_err() {
        back.record_not_updated = true;
    }
    Ok(back)
}
