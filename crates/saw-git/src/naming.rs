//! Builds branch names: one ref-safe segment, and a name that is free to push.

/// The segment given for text that leaves nothing ref-safe.
pub const SEGMENT_FALLBACK: &str = "base";

/// The most numbered siblings tried when the caller names no limit.
pub const SIBLING_LIMIT: usize = 20;

/// Tell whether a text can name a branch.
pub fn is_branch_name(name: &str) -> bool {
    let is_refused = |ch: char| ch.is_control() || matches!(ch, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\');
    let is_part = |part: &str| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock");
    name.split('/').all(is_part) && name != "@" && !name.starts_with('-') && !name.ends_with('.') && !name.contains("..") && !name.contains("@{") && !name.contains(is_refused)
}

/// Reduce text to one ref-safe path segment, never empty and never nested.
pub fn ref_safe_segment(text: &str, limit: usize, fallback: &str) -> String {
    let flat = runs_of_unsafe_as_dashes(text).replace("..", "-");
    let trimmed = flat.trim_matches(at_an_edge);
    let mut segment = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if !(ch == '-' && segment.ends_with('-')) {
            segment.push(ch);
        }
    }
    let cut: String = segment.chars().take(limit).collect();
    let kept = ended_as_a_ref_may(&cut);
    if kept.is_empty() { fallback.to_string() } else { kept.to_string() }
}

/// Tell whether a character is dropped from the ends of a segment.
fn at_an_edge(ch: char) -> bool {
    matches!(ch, '.' | '_' | '-')
}

/// Drop what a cut leaves at the end of a segment that no ref ends with.
fn ended_as_a_ref_may(cut: &str) -> &str {
    let ended = cut.trim_end_matches(at_an_edge);
    ended.strip_suffix(".lock").map_or(ended, ended_as_a_ref_may)
}

/// Write each run of characters a ref may not carry as one `-`.
fn runs_of_unsafe_as_dashes(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    let mut in_unsafe_run = false;
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            written.push(ch);
            in_unsafe_run = false;
        } else if !in_unsafe_run {
            written.push('-');
            in_unsafe_run = true;
        }
    }
    written
}

/// Pick a name, or its first numbered sibling that is free or can be fast-forwarded.
pub fn choose_branch(
    name: &str,
    exists: &mut dyn FnMut(&str) -> bool,
    fast_forwardable: &mut dyn FnMut(&str) -> bool,
    limit: usize,
) -> String {
    if !exists(name) || fast_forwardable(name) {
        return name.to_string();
    }
    for number in 2..=limit {
        let candidate = sibling(name, number);
        if !exists(&candidate) || fast_forwardable(&candidate) {
            return candidate;
        }
    }
    name.to_string()
}

/// Name the numbered sibling of a branch.
fn sibling(name: &str, number: usize) -> String {
    format!("{name}-{number}")
}

/// Name the branches `choose_branch` passed over to reach the one it chose.
pub fn passed_over(name: &str, chosen: &str, limit: usize) -> Vec<String> {
    let tried: Vec<String> = std::iter::once(name.to_string()).chain((2..=limit).map(|number| sibling(name, number))).collect();
    match tried.iter().position(|candidate| candidate == chosen) {
        Some(at) => tried[..at].to_vec(),
        None => Vec::new(),
    }
}
