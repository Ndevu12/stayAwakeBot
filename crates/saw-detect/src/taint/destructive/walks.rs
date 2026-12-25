//! Tells whether a walk of the home folder leads to a delete: a delete still in the walk's scope, or
//! a function that walks home whose result is handed to a function that deletes.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError, escape};

use super::home::{named_file_cleanup_end, same_scope, targets_home};
use super::patterns::{DELETE, WALK_HOME};
use crate::taint::text_places::{after_chars, longer_than};
use saw_utils::patterns::{Compiled, compiled};

static JS_CALLABLE: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(
        r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(|",
        r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\()"
    ))
});
static PY_CALLABLE: Compiled = LazyLock::new(|| Pattern::new(r"(?m)^([ \t]*)def\s+([A-Za-z_]\w*)\s*\("));
/// A line of code, neither blank nor a comment, with its indent.
static PY_CODE_LINE: Compiled = LazyLock::new(|| Pattern::new(r"(?m)^(?![ \t]*(?:#|$))([ \t]*)\S"));

const MAX_CALLABLES: usize = 200;
/// The most characters between a JavaScript function's name and the brace its body opens with.
const MAX_HEAD_CHARACTERS: usize = 200;
/// The characters after a call of a walker in which a deleter is looked for.
const WIRING_WINDOW: usize = 300;
/// The most walkers, and deleters, looked at.
const MAX_WIRED: usize = 40;
const MAX_WALK_TO_DELETE: usize = 4_000;

/// List the named functions of a text with their bodies: brace-matched for JavaScript, bounded by
/// indent for Python, at most two hundred. Takes the text. Returns each name and body, or why a
/// search stopped.
fn callable_bodies(text: &str) -> Result<Vec<(&str, &str)>, PatternError> {
    let mut bodies = Vec::new();
    for callable in compiled(&JS_CALLABLE)?.matches_from(text, 0) {
        let callable = callable?;
        let name = callable.group_span(1).or(callable.group_span(2)).map(|(start, end)| &text[start..end]);
        let Some(brace) = text[callable.end()..].find('{').map(|offset| callable.end() + offset) else { continue };
        let Some(name) = name else { continue };
        if longer_than(&text[callable.end()..brace], MAX_HEAD_CHARACTERS) {
            continue;
        }
        bodies.push((name, &text[brace..brace_matched_end(text, brace)]));
        if bodies.len() >= MAX_CALLABLES {
            return Ok(bodies);
        }
    }
    for callable in compiled(&PY_CALLABLE)?.matches_from(text, 0) {
        let callable = callable?;
        let indent = callable.group(1).unwrap_or_default().len();
        let rest = &text[callable.end()..];
        let mut end = rest.len();
        for line in compiled(&PY_CODE_LINE)?.matches_from(rest, 0) {
            let line = line?;
            if line.group(1).unwrap_or_default().len() <= indent && line.start() > 0 {
                end = line.start();
                break;
            }
        }
        let name = callable.group_span(2).map_or("", |(start, end)| &text[start..end]);
        bodies.push((name, &rest[..end]));
        if bodies.len() >= MAX_CALLABLES {
            break;
        }
    }
    Ok(bodies)
}

/// Find the brace that closes the one a body opens with. Takes the text and the opening brace's
/// byte position. Returns the closing brace's position, or the text's end when it never closes.
fn brace_matched_end(text: &str, open: usize) -> usize {
    let mut depth = 0i64;
    for (offset, ch) in text[open..].char_indices() {
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                return open + offset;
            }
        }
    }
    text.len()
}

/// Tell whether a function that walks home has its result handed to a function that deletes: a
/// deleter is named soon after a call of the walker. Takes the text. Returns the answer, or why a
/// search stopped.
pub(super) fn walk_result_reaches_a_deleter(text: &str) -> Result<bool, PatternError> {
    let (mut walkers, mut deleters) = (Vec::new(), Vec::new());
    for (name, body) in callable_bodies(text)? {
        if walks_home(body)? {
            walkers.push(name);
        } else if compiled(&DELETE)?.is_match(body)? {
            deleters.push(name);
        }
    }
    if walkers.is_empty() || deleters.is_empty() {
        return Ok(false);
    }
    let deleter_names: Vec<String> = deleters.iter().take(MAX_WIRED).map(|name| escape(name)).collect();
    let deleter = Pattern::new(&format!(r"(?:{})\b", deleter_names.join("|")))?;
    for walker in walkers.iter().take(MAX_WIRED) {
        let call = Pattern::new(&[r"(?<!function )(?<!def )\b", &escape(walker), r"\s*\("].concat())?;
        for hit in call.matches_from(text, 0) {
            let hit = hit?;
            if deleter.is_match(&text[hit.end()..after_chars(text, hit.end(), WIRING_WINDOW)])? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Tell whether a function body walks home. Takes the body. Returns the answer, or why a search
/// stopped.
fn walks_home(body: &str) -> Result<bool, PatternError> {
    for walk in compiled(&WALK_HOME)?.matches_from(body, 0) {
        let walk = walk?;
        if targets_home(body, walk.start(), walk.end())? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Tell whether a walk rooted at home has a delete still in its scope, checked at every walk. A
/// `find` that removes only the files of one name is looked past. Takes the text. Returns the
/// answer, or why a search stopped.
pub(super) fn walks_home_and_deletes(text: &str) -> Result<bool, PatternError> {
    for walk in compiled(&WALK_HOME)?.matches_from(text, 0) {
        let walk = walk?;
        if !targets_home(text, walk.start(), walk.end())? {
            continue;
        }
        let after_cleanup = named_file_cleanup_end(text, walk.end())?.filter(|end| *end != 0).unwrap_or(walk.end());
        for delete in compiled(&DELETE)?.matches_from(text, after_cleanup) {
            let gap = &text[walk.end()..delete?.start()];
            if longer_than(gap, MAX_WALK_TO_DELETE) {
                break;
            }
            if same_scope(gap)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
