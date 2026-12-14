//! Reads the terminal commands an editor's chat and agent tools run without asking, from the
//! `chat.tools.terminal.autoApprove` setting in its settings text.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};

use crate::host::risky_commands;

type Compiled = LazyLock<Result<Pattern, PatternError>>;

static BLANKET_TRUE: Compiled = LazyLock::new(|| Pattern::new(r#""chat\.tools\.terminal\.autoApprove"\s*:\s*true\b"#));
static SETTING_KEY: Compiled = LazyLock::new(|| Pattern::new(r#""chat\.tools\.terminal\.autoApprove"\s*:\s*"#));
static APPROVED_REGEX_ENTRY: Compiled = LazyLock::new(|| Pattern::new(r#""(/[^"]*/)"\s*:\s*(?:true\b|\{[^{}]*"approve"\s*:\s*true)"#));
static APPROVED_ENTRY: Compiled = LazyLock::new(|| Pattern::new(r#""([^"]*)"\s*:\s*(?:true\b|\{[^{}]*"approve"\s*:\s*true)"#));

/// The regex bodies that match every command line.
const CATCH_ALL_REGEX_BODIES: [&str; 13] = ["", ".", ".*", ".+", "^", "$", "^$", "^.*$", "^.*", ".*$", "^.+$", "^.+", ".+$"];

fn pattern(compiled: &'static Compiled) -> Result<&'static Pattern, PatternError> {
    compiled.as_ref().map_err(Clone::clone)
}

/// Tell whether the setting is the single value `true`, which approves every terminal command.
/// Takes the settings text. Returns the answer, or why the search stopped.
pub fn blanket_autoapprove(text: &str) -> Result<bool, PatternError> {
    pattern(&BLANKET_TRUE)?.is_match(text)
}

/// Return the setting's object value, its braces balanced and braces inside quoted keys ignored.
/// Takes the settings text. Returns the object's text or none, or why the search stopped. A setting
/// that is absent, or whose value is not an object, gives none.
fn autoapprove_block(text: &str) -> Result<Option<&str>, PatternError> {
    let Some(key) = pattern(&SETTING_KEY)?.search(text)? else { return Ok(None) };
    let start = key.end();
    if !text[start..].starts_with('{') {
        return Ok(None);
    }
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for (offset, ch) in text[start..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(Some(&text[start..start + offset + 1]));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

/// List the first group of every approved entry a pattern finds in the setting's object, each once,
/// in the order written. Takes the settings text, the pattern and which entries to keep. Returns
/// them, or why a search stopped.
fn approved_entries(text: &str, entry: &'static Compiled, keep: impl Fn(&str) -> Result<bool, PatternError>) -> Result<Vec<String>, PatternError> {
    let Some(block) = autoapprove_block(text)? else { return Ok(Vec::new()) };
    let mut found: Vec<String> = Vec::new();
    for matched in pattern(entry)?.find_all(block)? {
        let key = matched.group(1).unwrap_or_default();
        if keep(key)? && !found.iter().any(|seen| seen == key) {
            found.push(key.to_string());
        }
    }
    Ok(found)
}

/// Name the approved regex keys that match every command line. Takes the settings text. Returns each key once, or why a search stopped.
pub fn catchall_autoapprove_entries(text: &str) -> Result<Vec<String>, PatternError> {
    approved_entries(text, &APPROVED_REGEX_ENTRY, |key| Ok(CATCH_ALL_REGEX_BODIES.contains(&&key[1..key.len() - 1])))
}

/// Tell whether the setting approves every command: the blanket `true`, or an approved regex key
/// that matches every command line. Takes the settings text. Returns the answer, or why a search
/// stopped.
pub fn approves_everything(text: &str) -> Result<bool, PatternError> {
    Ok(blanket_autoapprove(text)? || !catchall_autoapprove_entries(text)?.is_empty())
}

/// Name every command the setting approves, in the settings' own spelling. Takes the settings text.
/// Returns each key once, a key set to false left out, or why a search stopped.
pub fn approved_autoapprove_keys(text: &str) -> Result<Vec<String>, PatternError> {
    approved_entries(text, &APPROVED_ENTRY, |_| Ok(true))
}

/// Name the approved entries whose command is risky. Takes the settings text. Returns each entry's
/// own key once, or why a search stopped.
pub fn risky_autoapprove_entries(text: &str) -> Result<Vec<String>, PatternError> {
    approved_entries(text, &APPROVED_ENTRY, |key| Ok(!risky_commands::named_anywhere(key)?.is_empty()))
}
