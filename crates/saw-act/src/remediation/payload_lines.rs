//! Whether one line, or one statement of it, is provably payload: dense packed text carrying a
//! loader fingerprint, with nothing readable left once concealment and encoded runs are gone.

use saw_detect::obfuscation::{ENTROPY_ABS, MAX_PROSE_SPACE_FRAC};
use saw_detect::source_text::shannon;
use saw_utils::characters::is_control_or_line_separator;
use saw_utils::program_text::stripped;
use saw_utils::patterns::PatternError;

use super::loader_fingerprints::LoaderFingerprints;

const MIN_PAYLOAD_LINE: usize = 120;
const MIN_ENCODED_RUN: usize = 40;

/// Tell whether a line, stripped, is long, random and nearly free of spaces and tabs.
pub fn is_packed_line(line: &str) -> bool {
    let kept = stripped(line);
    let length = kept.chars().count();
    if length < MIN_PAYLOAD_LINE {
        return false;
    }
    let spaces = kept.chars().filter(|ch| *ch == ' ' || *ch == '\t').count();
    shannon(kept) >= ENTROPY_ABS && spaces as f64 / length as f64 <= MAX_PROSE_SPACE_FRAC
}

/// Tell whether a character only pads or hides a seam: a space, a tab, or a control, format or separator character.
pub fn is_concealment(ch: char) -> bool {
    ch == ' ' || ch == '\t' || is_control_or_line_separator(ch) || is_space_separator(ch)
}

/// Tell whether Unicode puts a character in its space separator category.
fn is_space_separator(ch: char) -> bool {
    matches!(ch, ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

/// Drop the concealment characters at both ends of a text.
pub(super) fn strip_concealment(text: &str) -> &str {
    text.trim_matches(is_concealment)
}

/// Remove every run of 40 or more base64 characters.
fn without_encoded_runs(text: &str) -> String {
    let encoded = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=');
    let (mut kept, mut run) = (String::new(), String::new());
    for ch in text.chars() {
        if encoded(ch) {
            run.push(ch);
            continue;
        }
        if run.chars().count() < MIN_ENCODED_RUN {
            kept.push_str(&run);
        }
        run.clear();
        kept.push(ch);
    }
    if run.chars().count() < MIN_ENCODED_RUN {
        kept.push_str(&run);
    }
    kept
}

/// Tell whether one `;` statement is payload: concealment only, a fingerprinted statement, or an encoded blob.
fn statement_is_payload(statement: &str, fingerprints: &LoaderFingerprints) -> Result<bool, PatternError> {
    let kept = strip_concealment(statement);
    if kept.is_empty() || fingerprints.fires(kept)? {
        return Ok(true);
    }
    Ok(strip_concealment(&without_encoded_runs(kept)).is_empty())
}

/// Tell whether an added line is payload end to end: packed, fingerprinted, and every statement payload.
pub fn line_is_pure_payload(line: &str, fingerprints: &LoaderFingerprints) -> Result<bool, PatternError> {
    if !(is_packed_line(line) && fingerprints.fires(line)?) {
        return Ok(false);
    }
    for statement in line.split(';') {
        if !statement_is_payload(statement, fingerprints)? {
            return Ok(false);
        }
    }
    Ok(true)
}
