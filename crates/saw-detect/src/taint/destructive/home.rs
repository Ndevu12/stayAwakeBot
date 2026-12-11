//! Tells whether a delete or a walk reaches the home folder itself: through a reference to home that
//! names no folder inside it, or through a name still bound to home where the delete runs.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError, escape};

use super::patterns::{CLEANUP_END, CLEANUP_ROOT_CLOSE, CLEANUP_STEP, COMMENT_LINE, HOME, HOME_ROOT, NAMED_INSIDE_HOME, TRAVERSAL, WITHIN_STATEMENT};
use crate::taint::text_places::{Compiled, compiled};

const CLEANUP_STEPS_MAX: usize = 12;
/// The kinds of `find` step, in the order of their groups in the step pattern.
const CLEANUP_STEP_KINDS: [&str; 7] = ["name", "files", "narrows", "deletes", "removes", "hands_to_rm", "quiet"];
const CLEANUP_REMOVALS: [&str; 3] = ["deletes", "removes", "hands_to_rm"];

// The recursive deletes whose target is a name: `rimraf` or `rm -rf`, a recursive `rmSync`, and
// `shutil.rmtree`.
static RIMRAF_OF_A_NAME: Compiled =
    LazyLock::new(|| Pattern::ignoring_case(&[r"(?:\brimraf\s*\(|\brm\s+-(?=[a-z]*(?:rf|fr))[a-z]*\s+)", WITHIN_STATEMENT, r"([A-Za-z_$][\w$]*)\b"].concat()));
static RMSYNC_OF_A_NAME: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(&[r"(?:\brmSync|\bfs\.rm|\brmdirSync)\s*\(", WITHIN_STATEMENT, r"([A-Za-z_$][\w$]*)\b", WITHIN_STATEMENT, r"recursive\s*:\s*true"].concat())
});
static RMTREE_OF_A_NAME: Compiled = LazyLock::new(|| Pattern::ignoring_case(r"\bshutil\.rmtree\s*\(\s*\$?\{?([A-Za-z_$][\w$]*)\b"));
static NEW_TOPLEVEL_DEF: Compiled = LazyLock::new(|| Pattern::new(r"(?m)^(?:def|class)\s"));

/// Tell whether a reference to home names home itself rather than a folder inside it. Takes the
/// text and the byte position just after the reference. Returns the answer, or why a search stopped.
fn reaches_home_itself(text: &str, after: usize) -> Result<bool, PatternError> {
    match compiled(&NAMED_INSIDE_HOME)?.match_at(text, after)? {
        None => Ok(true),
        Some(named) => compiled(&TRAVERSAL)?.is_match(named.group(1).unwrap_or_default()),
    }
}

/// Tell whether a match reaches home itself: a reference to home inside it does. Takes the text and
/// the match's byte span. Returns the answer, or why a search stopped.
pub(super) fn targets_home(text: &str, start: usize, end: usize) -> Result<bool, PatternError> {
    for reference in compiled(&HOME_ROOT)?.matches_from(&text[..end], start) {
        if reaches_home_itself(text, reference?.end())? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Find where a walk of home ends when it is one `find` command that removes only the files of one
/// exact name. Takes the text and where the walk's match ends. Returns the byte position just after
/// that command, or None when the walk is not one, or why a search stopped.
pub(super) fn named_file_cleanup_end(text: &str, walk_end: usize) -> Result<Option<usize>, PatternError> {
    let mut at = compiled(&CLEANUP_ROOT_CLOSE)?.match_at(text, walk_end)?.map_or(walk_end, |close| close.end());
    let mut steps: Vec<&str> = Vec::new();
    while steps.len() < CLEANUP_STEPS_MAX {
        let Some(step) = compiled(&CLEANUP_STEP)?.match_at(text, at)? else { break };
        let kind = (1..=CLEANUP_STEP_KINDS.len()).rev().find(|group| step.group_span(*group).is_some());
        steps.push(kind.map_or("", |group| CLEANUP_STEP_KINDS[group - 1]));
        at = step.end();
    }
    let removals: Vec<usize> = (0..steps.len()).filter(|index| CLEANUP_REMOVALS.contains(&steps[*index])).collect();
    let names = steps.iter().filter(|kind| **kind == "name").count();
    if names != 1 || removals.len() != 1 || compiled(&CLEANUP_END)?.match_at(text, at)?.is_none() {
        return Ok(None);
    }
    if steps[removals[0]] == "deletes" && !steps[..removals[0]].contains(&"files") {
        return Ok(None);
    }
    Ok(Some(at))
}

/// Blank every whole-line comment. Takes the text. Returns it with those lines as spaces, or why
/// the search stopped.
pub(super) fn without_comment_lines(text: &str) -> Result<String, PatternError> {
    compiled(&COMMENT_LINE)?.replace_all(text, &mut |line| " ".repeat(line.as_str().chars().count()))
}

/// Tell whether a recursive delete's target is a name that still holds the home folder there: the
/// nearest binding of the name before the delete is to home, the name is not assigned again in
/// between, and the binding's block has not closed. Takes the text. Returns the answer, or why a
/// search stopped.
pub(super) fn recursive_delete_of_home_name(text: &str) -> Result<bool, PatternError> {
    for deletes in [&RIMRAF_OF_A_NAME, &RMSYNC_OF_A_NAME, &RMTREE_OF_A_NAME] {
        for delete in compiled(deletes)?.matches_from(text, 0) {
            let delete = delete?;
            let name = delete.group(1).unwrap_or_default();
            let Some(bound) = last_home_binding_before(text, name, delete.start())? else { continue };
            let gap = &text[bound..delete.start()];
            if rebound(gap, name)? || !same_scope(gap)? {
                continue;
            }
            return Ok(true);
        }
    }
    Ok(false)
}

/// Find the nearest binding of a name to home before a position. Takes the text, the name and the
/// byte position. Returns where that binding ends, or None, or why a search stopped.
fn last_home_binding_before(text: &str, name: &str, before: usize) -> Result<Option<usize>, PatternError> {
    let binding = Pattern::ignoring_case(&[r"(?:(?:const|let|var)\s+)?(?<![.\w$])", &escape(name), r"\s*=(?!=)\s*", WITHIN_STATEMENT, HOME].concat())?;
    let mut last = None;
    for found in binding.matches_from(&text[..before], 0) {
        let found = found?;
        if targets_home(text, found.start(), found.end())? {
            last = Some(found.end());
        }
    }
    Ok(last)
}

/// Tell whether a name is assigned something else in a stretch of text. Takes the stretch and the
/// name. Returns the answer, or why the pattern failed.
fn rebound(gap: &str, name: &str) -> Result<bool, PatternError> {
    Pattern::new(&[r"(?<![.\w$])", &escape(name), r"\s*=(?!=)"].concat())?.is_match(gap)
}

/// Tell whether a stretch of text stays inside the scope it starts in: its braces never close that
/// scope, and no top-level Python definition starts in it. Takes the stretch. Returns the answer, or
/// why the search stopped.
pub(super) fn same_scope(gap: &str) -> Result<bool, PatternError> {
    if crate::taint::rebinding::scope_closed(gap) {
        return Ok(false);
    }
    Ok(!compiled(&NEW_TOPLEVEL_DEF)?.is_match(gap)?)
}
