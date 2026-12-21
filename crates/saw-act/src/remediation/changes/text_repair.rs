//! The repair of a change made by editing a file's text, and its proof that the rest survived.

use super::ignore_file::GitignoreMarkers;
use super::settings_repair::{keeps_the_rest, strip_settings_autorun};
use super::{ChangeAction, ChangeError};

/// Repairs a file's text for one kind of change.
pub enum TextRepair<'a> {
    Settings,
    Gitignore(&'a GitignoreMarkers),
}

impl<'a> TextRepair<'a> {
    /// The text repair of an action, None when the action does not edit text.
    pub fn for_action(action: ChangeAction, gitignore_markers: &'a GitignoreMarkers) -> Option<TextRepair<'a>> {
        match action {
            ChangeAction::StripSettings => Some(TextRepair::Settings),
            ChangeAction::StripGitignore => Some(TextRepair::Gitignore(gitignore_markers)),
            ChangeAction::Remove => None,
        }
    }

    /// The repaired text, None when the text is empty or needs no repair.
    pub fn repair(&self, text: &str) -> Result<Option<String>, ChangeError> {
        if text.is_empty() {
            return Ok(None);
        }
        let repaired = match self {
            TextRepair::Settings => strip_settings_autorun(text)?,
            TextRepair::Gitignore(markers) => markers.strip(text)?,
        };
        Ok((repaired != text).then_some(repaired))
    }

    /// Whether every other setting survived the rewrite, None for a repair that offers no proof.
    pub fn proves(&self, before: &str, after: &str) -> Result<Option<bool>, ChangeError> {
        match self {
            TextRepair::Settings => keeps_the_rest(before, after).map(Some),
            TextRepair::Gitignore(_) => Ok(None),
        }
    }
}
