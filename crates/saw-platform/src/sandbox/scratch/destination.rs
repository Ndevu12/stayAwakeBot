//! Chooses the folder for what the operator asked saw to write, as main's `destination_dir` does.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::Scratch;
use crate::files::error_reason;
use crate::sandbox::write::{AtALink, Mode, WriteError, make_folder, replace};

/// The file written and removed to learn whether a folder takes files.
const WRITE_CHECK: &str = ".saw-write-check";

/// The folder chosen for what the operator asked for, and the error line naming a replaced folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub folder: PathBuf,
    pub notice: Option<String>,
}

impl Scratch {
    /// Choose the folder for what the operator asked for: the one named, else a kept one and the line
    /// saying why. Takes the named folder and what it is for. Returns the choice.
    pub fn destination_dir(&self, preferred: &Path, purpose: &str) -> io::Result<Destination> {
        let why = match takes_files(preferred) {
            Ok(()) => return Ok(Destination { folder: preferred.to_path_buf(), notice: None }),
            Err(WriteError::Redirected(_)) => "is reached through a link saw does not follow".to_string(),
            Err(WriteError::Io(error)) => format!("cannot be written ({})", error_reason(&error)),
            Err(WriteError::NotAsWritten) => format!("cannot be written ({})", WriteError::NotAsWritten),
        };
        let kept = self.kept_dir(purpose)?;
        let notice = format!("error: {purpose} directory {} {why}; saw wrote the {purpose} to {} instead.", preferred.display(), kept.display());
        Ok(Destination { folder: kept, notice: Some(notice) })
    }
}

/// Make a folder and write and remove a file in it. Takes the folder. Returns nothing, or why it
/// does not take files.
fn takes_files(folder: &Path) -> Result<(), WriteError> {
    make_folder(folder, None)?;
    let check = folder.join(WRITE_CHECK);
    let _ = replace(&check, b"", Mode::Set(0o600), AtALink::Refuse);
    fs::remove_file(&check)?;
    Ok(())
}
