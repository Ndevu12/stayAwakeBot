//! Works out every edit a set of editor findings asks for, on a copy of the settings text.

use std::collections::BTreeSet;

use saw_utils::jsonc::editing::{set_member, set_value, value_at, Edit};
use saw_utils::patterns::PatternError;

use super::{Correction, EditorRules};

/// One edit the plan makes: the finding it answers, the edit, and the keys that lead to the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub finding: String,
    pub edit: Edit,
    pub path: Vec<String>,
}

/// Why a finding gets no edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    Already,
    CannotWrite,
}

/// A finding the plan does not answer, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub finding: String,
    pub reason: SkipReason,
    pub detail: String,
}

fn cannot_write(finding: &str, key: &str) -> Skipped {
    Skipped { finding: finding.into(), reason: SkipReason::CannotWrite, detail: format!("\"{key}\" is not somewhere this can write to without guessing") }
}

fn already(finding: &str, detail: &str) -> Skipped {
    Skipped { finding: finding.into(), reason: SkipReason::Already, detail: detail.into() }
}

/// Apply every edit the findings ask for to a copy of the settings text, with what was and was not planned.
pub fn plan(rules: &dyn EditorRules, text: &str, findings: &BTreeSet<String>) -> Result<(String, Vec<Planned>, Vec<Skipped>), PatternError> {
    let mut text = text.to_string();
    let (mut planned, mut skipped) = (Vec::new(), Vec::new());
    for finding in findings {
        let Some(correction) = rules.correction_for(finding) else { continue };
        if correction.turns_off_entries {
            text = turn_off_dangerous(rules, text, finding, &correction.key, &mut planned, &mut skipped)?;
            continue;
        }
        let Some(correct) = correction.correct.as_deref() else { continue };
        if value_at(&text, &correction.key)?.as_deref() == Some(correct) {
            skipped.push(already(finding, "already set to that value when it was read"));
            continue;
        }
        match set_value(&text, &correction.key, correct)? {
            None => skipped.push(cannot_write(finding, &correction.key)),
            Some((edited, edit)) => {
                text = edited;
                planned.push(Planned { finding: finding.clone(), edit, path: vec![correction.key.clone()] });
            }
        }
    }
    Ok((text, planned, skipped))
}

/// Turn off, one entry at a time, every auto-approved command a finding names.
fn turn_off_dangerous(
    rules: &dyn EditorRules,
    text: String,
    finding: &str,
    key: &str,
    planned: &mut Vec<Planned>,
    skipped: &mut Vec<Skipped>,
) -> Result<String, PatternError> {
    if rules.approves_every_command(&text)? {
        return Ok(match set_value(&text, key, "false")? {
            None => {
                skipped.push(cannot_write(finding, key));
                text
            }
            Some((edited, edit)) => {
                planned.push(Planned { finding: finding.into(), edit, path: vec![key.into()] });
                edited
            }
        });
    }
    let named = if finding == "editor-autoapprove-commands" { rules.approved_commands(&text)? } else { rules.dangerous_commands(&text)? };
    if named.is_empty() {
        skipped.push(already(finding, "no auto-approved command was named when it was read"));
        return Ok(text);
    }
    let mut text = text;
    for entry in named {
        if let Some((edited, edit)) = set_member(&text, key, &entry, "false")? {
            text = edited;
            planned.push(Planned { finding: finding.into(), edit, path: vec![key.into(), entry] });
            continue;
        }
        match set_member(&text, &entry, "approve", "false")? {
            None => skipped.push(cannot_write(finding, &entry)),
            Some((edited, edit)) => {
                text = edited;
                planned.push(Planned { finding: finding.into(), edit, path: vec![key.into(), entry, "approve".into()] });
            }
        }
    }
    Ok(text)
}

/// Keep the findings a setting answers.
pub fn answerable(rules: &dyn EditorRules, findings: &[String]) -> BTreeSet<String> {
    findings
        .iter()
        .filter(|finding| rules.correction_for(finding).is_some_and(|correction: Correction| correction.correct.is_some() || correction.turns_off_entries))
        .cloned()
        .collect()
}
