//! Writes a plan's workflows below a folder, only where they are the folder's own files.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use saw_model::gate::{SetupPlan, WorkflowChange};
use saw_platform::files::{error_reason, is_safe_write_target, path_of_text};
use saw_platform::sandbox::write::{AtALink, Mode, WriteError, replace};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, code, on_one_line};
use saw_utils::text_forms::quoted_text;

/// Why a workflow was not written, with its path.
pub enum NotWritten {
    /// Its path is a link, lies behind one or leads outside the folder.
    Linked(SurrogateText),
    /// Its path lies in another repository, or something that is no file is there.
    Taken(SurrogateText, &'static str),
    /// The system refused, in the words shown, after the workflows named were written.
    Failed(SurrogateText, String, Vec<SurrogateText>),
}

impl NotWritten {
    /// Say what was not written and why, and what was written before it.
    pub fn said(&self) -> SurrogateText {
        match self {
            NotWritten::Linked(path) => SurrogateText::surrounded("refusing to write ", &on_one_line(path), " — it is a symlink or escapes the repo"),
            NotWritten::Taken(path, why) => SurrogateText::surrounded("refusing to write ", &on_one_line(path), &format!(" — {why}")),
            NotWritten::Failed(path, why, before) => {
                let shown: Vec<String> = before.iter().map(|path| code(path, PLAIN_LIMIT)).collect();
                let written = if shown.is_empty() { String::new() } else { format!(". Already changed: {}", shown.join(", ")) };
                SurrogateText::surrounded("could not write ", &on_one_line(path), &format!(": {why}{written}"))
            }
        }
    }
}

/// Write every workflow of a plan below a folder with these submodules, none when one's place is not the folder's own.
/// Gives their paths below the folder.
pub fn write_below(folder: &Path, submodules: &[PathBuf], plan: &SetupPlan) -> Result<Vec<PathBuf>, NotWritten> {
    let files = plan.changes.iter().map(|change| place_of(folder, change, submodules)).collect::<Result<Vec<PathBuf>, NotWritten>>()?;
    for (at, (change, file)) in plan.changes.iter().zip(&files).enumerate() {
        let before = || plan.changes[..at].iter().map(|change| change.path.clone()).collect();
        write_one(&folder.join(file), &change.content).map_err(|why| NotWritten::Failed(change.path.clone(), why, before()))?;
    }
    Ok(files)
}

/// Give a workflow's path below a folder, once it is known to be the folder's own to write.
fn place_of(folder: &Path, change: &WorkflowChange, submodules: &[PathBuf]) -> Result<PathBuf, NotWritten> {
    let file = path_of_text(&change.path).filter(|file| is_safe_write_target(&folder.join(file), folder)).ok_or_else(|| NotWritten::Linked(change.path.clone()))?;
    let is_another = |above: &Path| submodules.iter().any(|submodule| submodule == above) || fs::symlink_metadata(folder.join(above).join(".git")).is_ok();
    if file.ancestors().skip(1).filter(|above| !above.as_os_str().is_empty()).any(is_another) {
        return Err(NotWritten::Taken(change.path.clone(), "it lies in a repository of its own; run this there"));
    }
    if fs::symlink_metadata(folder.join(&file)).is_ok_and(|held| !held.is_file()) {
        return Err(NotWritten::Taken(change.path.clone(), "something that is not a file is there; move it away, then run this again"));
    }
    Ok(file)
}

fn write_one(at: &Path, content: &str) -> Result<(), String> {
    let holding = at.parent().unwrap_or(at);
    fs::create_dir_all(holding).map_err(|error| refused(&error, holding))?;
    replace(at, content.as_bytes(), Mode::AsAPlainWrite, AtALink::Refuse).map_err(|error| match error {
        WriteError::Io(error) => refused(&error, at),
        other => other.to_string(),
    })
}

/// Word a refusal of the system, with its number and the path it was about.
fn refused(error: &io::Error, path: &Path) -> String {
    match error.raw_os_error() {
        Some(number) => format!("[Errno {number}] {}: {}", error_reason(error), quoted_text(&path.display().to_string())),
        None => error.to_string(),
    }
}
