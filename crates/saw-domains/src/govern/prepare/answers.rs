//! The answers `saw govern prepare` gives when it does not judge an update: the decision left to
//! the user, and the status record each answer writes.

use std::path::{Component, Path};

use saw_model::documents::govern::{Decision, GovernField, Output, UncheckedDecision};

use super::super::held::LEAVE_UNCHANGED;
use super::super::status::StatusRecords;

pub const CLEAN: u8 = 0;
pub const FINDINGS: u8 = 1;
pub const INCOMPLETE: u8 = 2;
pub const RUN_AS_TYPED: &str = "run-as-typed";
pub const GIT_STOPPED: &str = "git stopped when saw ran the command";

/// The answer and its exit.
pub type Answer = (Vec<GovernField>, u8);

/// Write a folder with its `.` parts and a trailing separator dropped.
pub fn as_a_path(folder: &str) -> String {
    let path = Path::new(folder);
    let parts: Vec<Component> = path.components().filter(|part| *part != Component::CurDir).collect();
    if parts.is_empty() {
        return if folder.is_empty() { String::new() } else { ".".into() };
    }
    parts.iter().collect::<std::path::PathBuf>().to_string_lossy().into_owned()
}

/// Give the choices left to the user for an update saw did not check, and the scan to run after.
pub fn decision(scanned: &str) -> Decision {
    Decision::Unchecked(UncheckedDecision { choices: vec![RUN_AS_TYPED.into(), LEAVE_UNCHANGED.into()], scan_after: vec!["saw".into(), "scan".into(), scanned.into()] })
}

/// Answer an update saw could not check, leaving the decision to the user. The scan after it
/// covers the folder the command creates, else the open one.
pub fn unchecked(status: &StatusRecords<'_>, repo: &str, reason: &str, created: Option<&str>) -> Answer {
    status.write(Path::new(repo), "finished", None, &[reason.to_string()], None);
    let scanned = match created {
        Some(created) => as_a_path(&Path::new(repo).join(created).to_string_lossy()),
        None => as_a_path(repo),
    };
    (vec![GovernField::Reason(reason.into()), GovernField::Decision(decision(&scanned))], INCOMPLETE)
}

/// Write what git said, to its output and its errors.
pub fn said(output: &(String, String)) -> GovernField {
    GovernField::Output(Output { stdout: output.0.clone(), stderr: output.1.clone() })
}

/// Write that git stopped, with what it said when it said something.
pub fn git_stopped(said: &str) -> String {
    if said.is_empty() { GIT_STOPPED.into() } else { format!("{GIT_STOPPED}: {said}") }
}

/// Write an error in the system's words, without its number.
pub fn in_words(error: &str) -> String {
    match error.rfind(" (os error ") {
        Some(at) if error.ends_with(')') => error[..at].to_string(),
        _ => error.to_string(),
    }
}
