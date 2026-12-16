//! What putting the editor controls in place, or taking them back, did.

use std::path::PathBuf;

use saw_utils::encodings::surrogate_text::SurrogateText;

const GIVEN_BACK: u8 = 0;
const NOT_ALL_GIVEN_BACK: u8 = 3;

/// What one pass did to one editor's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorState {
    Corrected,
    AlreadyCorrect,
    NotWritten,
    CorrectedNotRecorded,
}

impl EditorState {
    /// Name the state as saw's records and documents name it.
    pub fn name(self) -> &'static str {
        match self {
            EditorState::Corrected => "corrected",
            EditorState::AlreadyCorrect => "already-correct",
            EditorState::NotWritten => "not-written",
            EditorState::CorrectedNotRecorded => "corrected-not-recorded",
        }
    }
}

/// What one pass did to one editor's settings, and the keys or the reason behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorOutcome {
    pub name: String,
    pub path: PathBuf,
    pub state: EditorState,
    pub detail: String,
}

/// What putting the editor controls in place did, one outcome per editor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EditorsCorrected {
    pub outcomes: Vec<EditorOutcome>,
}

impl EditorsCorrected {
    /// Tell whether every editor now holds the values saw knows are correct.
    pub fn settled(&self) -> bool {
        self.outcomes.iter().all(|outcome| outcome.state != EditorState::NotWritten)
    }

    /// Tell whether the pass wrote to any editor's settings.
    pub fn changed(&self) -> bool {
        self.outcomes.iter().any(|outcome| matches!(outcome.state, EditorState::Corrected | EditorState::CorrectedNotRecorded))
    }
}

/// What putting the editor settings back did, each change named by its file and key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EditorsTakenBack {
    pub restored: Vec<SurrogateText>,
    pub kept: Vec<SurrogateText>,
    pub failed: Vec<SurrogateText>,
    pub unreadable_record: bool,
    pub record_not_updated: bool,
}

impl EditorsTakenBack {
    /// Tell whether nothing saw changed is still changed, a key it added and kept counted as changed.
    pub fn done(&self) -> bool {
        self.failed.is_empty() && self.kept.is_empty() && !self.unreadable_record
    }

    /// Give the exit status of giving the editor controls back, a pass that stopped counted as failed.
    pub fn given_back_status(back: Option<&EditorsTakenBack>) -> u8 {
        match back {
            Some(back) if !back.unreadable_record && back.failed.is_empty() => GIVEN_BACK,
            _ => NOT_ALL_GIVEN_BACK,
        }
    }
}
