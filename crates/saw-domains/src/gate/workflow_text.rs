//! Writes the SAW Guard workflow `saw guard setup` installs: a job that scans and reports, one that
//! opens the fix on an infected verdict, and a weekly check of the pin.

use saw_utils::yaml;

use super::constants::{CHECKOUT_ACTION, SAW_GUARD_ACTION, SETUP_PYTHON_ACTION};

/// The workflow, each `<name>` filled in by `workflow_text`.
const WORKFLOW: &str = include_str!("written_gate.yml");

/// Write the workflow that pins the action to a commit and scans pushes to the branches.
pub fn workflow_text(commit: &str, branches: &[String]) -> String {
    let filled = [
        ("<checkout>", CHECKOUT_ACTION.to_string()),
        ("<python>", SETUP_PYTHON_ACTION.to_string()),
        ("<gate>", format!("{SAW_GUARD_ACTION}@{commit}")),
        ("<commit>", commit.to_string()),
        ("<branches>", branches.iter().map(|branch| listed_branch(branch)).collect::<Vec<_>>().join(", ")),
    ];
    filled.iter().fold(WORKFLOW.to_string(), |text, (name, value)| text.replace(name, value))
}

/// Write a branch's name for a `branches:` list, matching no other branch.
fn listed_branch(name: &str) -> String {
    let is_plain = name.starts_with(|ch: char| ch.is_ascii_alphabetic()) && name.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '/'));
    if is_plain && yaml::load(name).is_ok_and(|read| read.as_text() == Some(name)) {
        return name.to_string();
    }
    let mut written = String::from("\"");
    for (at, ch) in name.chars().enumerate() {
        match ch {
            '+' => written.push_str("\\\\+"),
            '!' if at == 0 => written.push_str("\\\\!"),
            '"' => written.push_str("\\\""),
            ch if is_shown_as_written(ch) => written.push(ch),
            ch => written.extend(ch.encode_utf16(&mut [0; 2]).iter().map(|unit| format!("\\u{unit:04x}"))),
        }
    }
    written + "\""
}

/// Tell whether a character may stand in a quoted YAML text as itself.
fn is_shown_as_written(ch: char) -> bool {
    !ch.is_control() && !matches!(ch, '\u{2028}' | '\u{2029}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}')
}
