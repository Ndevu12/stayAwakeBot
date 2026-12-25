//! The editor check's knowledge of editor settings, handed to the editor controls.

use saw_act::editor_controls::{Correction, EditorHere, EditorRules};
use saw_domains::host::editor::{auto_approve, grade_settings, setting_for};
use saw_domains::host::editors::installed;
use saw_platform::env::Environment;
use saw_utils::patterns::PatternError;

/// The editor check, reading this machine's editors from one environment.
pub struct EditorCheck<'a> {
    pub environment: &'a Environment,
}

impl EditorRules for EditorCheck<'_> {
    fn editors(&self) -> Vec<EditorHere> {
        installed(None, self.environment).editors.into_iter().map(|editor| EditorHere { name: editor.name, settings: editor.settings }).collect()
    }

    fn findings(&self, text: &str, name: &str) -> Result<Vec<String>, PatternError> {
        Ok(grade_settings(text, name)?.into_iter().map(|issue| issue.id).collect())
    }

    fn correction_for(&self, finding: &str) -> Option<Correction> {
        setting_for(finding).map(|setting| Correction {
            key: setting.key.into(),
            correct: setting.correct.map(String::from),
            turns_off_entries: setting.turns_off_entries,
        })
    }

    fn approves_every_command(&self, text: &str) -> Result<bool, PatternError> {
        auto_approve::blanket_autoapprove(text)
    }

    fn approved_commands(&self, text: &str) -> Result<Vec<String>, PatternError> {
        auto_approve::approved_autoapprove_keys(text)
    }

    fn dangerous_commands(&self, text: &str) -> Result<Vec<String>, PatternError> {
        let mut named = auto_approve::catchall_autoapprove_entries(text)?;
        named.extend(auto_approve::risky_autoapprove_entries(text)?);
        Ok(named)
    }
}
