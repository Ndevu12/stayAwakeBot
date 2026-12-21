//! Maps confirmed findings to structure-safe changes and applies them in a working copy, each
//! original kept in a rollback store.

mod applying;
mod backup;
mod ignore_file;
mod planning;
mod raw_bytes;
mod settings_repair;
mod text_repair;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use saw_platform::os_text::os_string_of_text;
use saw_utils::encodings::surrogate_text::SurrogateText;

use saw_detect::obfuscation::AnalysisError;
use saw_utils::json::reading::JsonError;
use saw_utils::patterns::PatternError;

pub use applying::{Applying, Condemned, remove_paths, remove_residual};
pub use backup::{backup, copy_file};
pub use ignore_file::{GitignoreMarkers, ensure_ignored};
pub use planning::{is_auto_fixable, plan, repair_for};
pub use settings_repair::{keeps_the_rest, strip_settings_autorun};
pub use text_repair::TextRepair;

/// The folder saw keeps its own working state in, inside a repository.
pub const SAW_DIR: &str = ".saw";
/// The folder the originals of changed files are kept in, inside a repository.
pub const ROLLBACK_DIR: &str = ".saw/rollback";

/// What a change does to its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangeAction {
    Remove,
    StripGitignore,
    StripSettings,
}

impl ChangeAction {
    /// The action's name as main writes it.
    pub fn name(self) -> &'static str {
        match self {
            ChangeAction::Remove => "remove",
            ChangeAction::StripGitignore => "strip-gitignore",
            ChangeAction::StripSettings => "strip-settings",
        }
    }
}

/// One change to one path, with a note on why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub action: ChangeAction,
    pub path: SurrogateText,
    pub detail: String,
}

/// Why a change could not be worked out or written: a file could not be read or written, an
/// analysis stopped, or a settings file could not be read as JSON.
#[derive(Debug)]
pub enum ChangeError {
    Io(io::Error),
    Analysis(AnalysisError),
    Json(JsonError),
}

impl fmt::Display for ChangeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeError::Io(error) => write!(formatter, "{error}"),
            ChangeError::Analysis(error) => write!(formatter, "{error}"),
            ChangeError::Json(error) => write!(formatter, "{error}"),
        }
    }
}

impl From<io::Error> for ChangeError {
    fn from(error: io::Error) -> ChangeError {
        ChangeError::Io(error)
    }
}

impl From<AnalysisError> for ChangeError {
    fn from(error: AnalysisError) -> ChangeError {
        ChangeError::Analysis(error)
    }
}

impl From<PatternError> for ChangeError {
    fn from(error: PatternError) -> ChangeError {
        ChangeError::Analysis(error.into())
    }
}

impl From<JsonError> for ChangeError {
    fn from(error: JsonError) -> ChangeError {
        ChangeError::Json(error)
    }
}

/// The place a repository path names under a root, an error for a name no file can carry.
pub(crate) fn under(root: &Path, relative: &SurrogateText) -> io::Result<PathBuf> {
    let named = os_string_of_text(relative).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a path name no file can carry"))?;
    Ok(root.join(named))
}

/// The rollback store of a repository.
pub fn rollback_path(root: &Path) -> PathBuf {
    root.join(ROLLBACK_DIR)
}
