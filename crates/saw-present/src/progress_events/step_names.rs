//! Names a step from the words a person sees, as main's `progress_events` names it.

use saw_utils::characters::{is_alnum, is_space, lowercase_text};

const LONGEST_STEP_NAME: usize = 80;

/// Drop the ellipsis a label ends on. Takes the label. Returns it trimmed, without a final `…` or
/// `...`.
pub fn without_ellipsis(label: &str) -> &str {
    let trimmed = label.trim_matches(is_space);
    match trimmed.strip_suffix('…').or_else(|| trimmed.strip_suffix("...")) {
        Some(shorter) => shorter.trim_end_matches(is_space),
        None => trimmed,
    }
}

/// Name a step from the words a person sees. Takes the label. Returns its words, lowered and joined
/// by `-`, or `step` when the label has no words.
pub fn step_id(label: &str) -> String {
    let lowered = lowercase_text(without_ellipsis(label));
    let words: Vec<&str> = lowered.split(|ch: char| !is_alnum(ch)).filter(|word| !word.is_empty()).collect();
    let name: String = words.join("-").chars().take(LONGEST_STEP_NAME).collect();
    if name.is_empty() { "step".to_string() } else { name }
}
