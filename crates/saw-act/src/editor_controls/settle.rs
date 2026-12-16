//! Puts the known-correct value in every editor here that lacks it, each write read back and recorded.

use std::path::Path;

use saw_model::editor_controls::{EditorOutcome, EditorState, EditorsCorrected};
use saw_platform::files::path_text;
use saw_platform::sandbox::write::{replace, AtALink};
use saw_utils::data_value::Value;

use super::landing::lands_where_it_was_aimed;
use super::plan::{answerable, plan, SkipReason};
use super::record::change;
use crate::change_record::remember;
use crate::config_file::{mode_kept, read_exactly};
use super::{EditorHere, EditorRules, PassStopped};

/// Correct every editor the rules find and record each change, one outcome per editor.
pub fn settle(rules: &dyn EditorRules, record: &Path) -> Result<EditorsCorrected, PassStopped> {
    let mut out = EditorsCorrected::default();
    for editor in rules.editors() {
        let (state, detail) = correct_one(rules, &editor, record)?;
        out.outcomes.push(EditorOutcome { name: editor.name, path: editor.settings, state, detail });
    }
    Ok(out)
}

fn correct_one(rules: &dyn EditorRules, editor: &EditorHere, record: &Path) -> Result<(EditorState, String), PassStopped> {
    let not_written = |detail: &str| Ok((EditorState::NotWritten, detail.to_string()));
    let Some(text) = read_exactly(&editor.settings) else { return not_written("its settings could not be read") };
    let findings = rules.findings(&text, &editor.name)?;
    let (corrected, planned, skipped) = plan(rules, &text, &answerable(rules, &findings))?;
    let refused: Vec<&str> = skipped.iter().filter(|skip| skip.reason == SkipReason::CannotWrite).map(|skip| skip.detail.as_str()).collect();
    if !refused.is_empty() {
        return not_written(&refused.join("; "));
    }
    if planned.is_empty() {
        return Ok((EditorState::AlreadyCorrect, String::new()));
    }
    if !lands_where_it_was_aimed(&text, &corrected, &planned) {
        return not_written("the corrected settings could not be confirmed");
    }
    if read_exactly(&editor.settings).as_deref() != Some(text.as_str()) {
        return not_written("its settings changed while this was reading them");
    }
    if replace(&editor.settings, corrected.as_bytes(), mode_kept(&editor.settings), AtALink::Refuse).is_err() {
        return not_written("the corrected settings could not be written");
    }
    let keys = planned.iter().map(|step| step.edit.key.as_str()).collect::<Vec<_>>().join(", ");
    let path = Value::text(path_text(&editor.settings));
    let changes = planned.iter().map(|step| change(path.clone(), &step.edit.key, &step.path, step.edit.was.as_deref())).collect();
    if !remember(record, changes)? {
        return Ok((EditorState::CorrectedNotRecorded, keys));
    }
    Ok((EditorState::Corrected, keys))
}
