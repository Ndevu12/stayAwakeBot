//! Finds constructs that turn data back into running code: a sink that runs code, a reflective or
//! obfuscated reach for one, a constructor call, and a decode that a command runner goes with.

mod bindings;
mod command_runs;
mod obfuscated_forms;
mod patterns;
mod require_vm;

use saw_utils::characters::{is_alnum, is_name_mark};
use saw_utils::patterns::{Pattern, PatternError};

use crate::taint::comment_runs::CommentRunWalk;
use crate::taint::has_corroborated_dynamic_exec;
use crate::taint::text_places::before_chars;
use command_runs::runs_a_command;
use obfuscated_forms::has_obfuscated_exec_forms;
use require_vm::REQUIRE_VM_RUN;
use patterns::{
    CHARCODE_CONSUMER, CONSTRUCTOR_EXEC, DECODE_PRIMITIVE, EXEC_SINK, EXEC_SINK_NO_DECODE, NEW_CLONE_PREFIX, NUM_ARRAY, REFLECTIVE_EXEC, SINK_NAME, STR_CONCAT_FOLD,
};
use saw_utils::patterns::compiled;

const MAX_FOLD_PASSES: usize = 24;
/// The characters before a computed constructor call looked at for the `new` of a clone.
const CLONE_PREFIX_CHARACTERS: usize = 48;

/// Tell whether a character can go on in a JavaScript name. Takes the character. Returns the answer.
fn continues_a_name(ch: char) -> bool {
    is_alnum(ch) || ch == '_' || ch == '$' || is_name_mark(ch)
}

/// Tell whether a sink match's name stands as a whole identifier, not inside a longer name. Takes
/// the text and the match's start and end. Returns the answer, or why the search stopped.
fn names_a_whole_sink(view: &str, start: usize, end: usize) -> Result<bool, PatternError> {
    let Some(name) = compiled(&SINK_NAME)?.search(&view[start..end])? else { return Ok(true) };
    let (name_start, name_end) = (start + name.start(), start + name.end());
    if view[..name_start].chars().next_back().is_some_and(continues_a_name) {
        return Ok(false);
    }
    Ok(!view[name_end..].chars().next().is_some_and(continues_a_name))
}

/// The next match of one way to find sinks at or after a place, kept until the walk passes it.
#[derive(Default)]
struct Ahead {
    searched_from: Option<usize>,
    found: Option<(usize, usize)>,
}

impl Ahead {
    /// Give the next match at or after a place, searching again only once the walk has passed the
    /// one kept. Takes the place and the search. Returns the match's start and end, or None.
    fn from(&mut self, at: usize, search: impl FnOnce(usize) -> Result<Option<(usize, usize)>, PatternError>) -> Result<Option<(usize, usize)>, PatternError> {
        let stale = match (self.searched_from, self.found) {
            (None, _) => true,
            (Some(_), Some((start, _))) => start < at,
            (Some(_), None) => false,
        };
        if stale {
            self.found = search(at)?;
            self.searched_from = Some(at);
        }
        Ok(self.found)
    }
}

/// Tell whether a sink pattern, and `require('vm').runInContext(` when asked, has a match whose
/// sink name stands whole, walking the matches as one alternation finds them: the first to start,
/// then the next from where it ends. Takes the pattern, the text and the walk of the require-vm
/// form, if it counts. Returns the answer, or why a search stopped.
fn has_sink_call(pattern: &Pattern, view: &str, require_vm: Option<&CommentRunWalk<'_, '_>>) -> Result<bool, PatternError> {
    let (mut by_pattern, mut by_require_vm) = (Ahead::default(), Ahead::default());
    let mut at = 0;
    while at <= view.len() {
        let found = by_pattern.from(at, |from| Ok(pattern.search_from(view, from)?.map(|found| (found.start(), found.end()))))?;
        let required = match require_vm {
            Some(walk) => by_require_vm.from(at, |from| walk.first_from(from))?,
            None => None,
        };
        let Some((start, end)) = [found, required].into_iter().flatten().min() else { return Ok(false) };
        if names_a_whole_sink(view, start, end)? {
            return Ok(true);
        }
        at = if end > start { end } else { end + view[end..].chars().next().map_or(1, char::len_utf8) };
    }
    Ok(false)
}

/// Join strings in the same quotes that are concatenated, `'ev'+'al'` becoming `'eval'`, pass after
/// pass until nothing changes, at most twenty-four passes. Takes the text. Returns it folded, or why
/// a search stopped.
pub fn fold_string_concats(text: &str) -> Result<String, PatternError> {
    let fold = compiled(&STR_CONCAT_FOLD)?;
    let mut folded = text.to_string();
    for _ in 0..MAX_FOLD_PASSES {
        let next = fold.replace_all(&folded, &mut |found| {
            let quote = found.group(1).unwrap_or_default();
            [quote, found.group(2).unwrap_or_default(), found.group(3).unwrap_or_default(), quote].concat()
        })?;
        if next == folded {
            return Ok(folded);
        }
        folded = next;
    }
    Ok(folded)
}

/// Tell whether a computed constructor call is not the `new` of a clone. Takes the text, the call's
/// start and whether every such call counts. Returns the answer, or why the search stopped.
fn constructor_call_counts(view: &str, start: usize, strict: bool) -> Result<bool, PatternError> {
    Ok(strict || !compiled(&NEW_CLONE_PREFIX)?.is_match(&view[before_chars(view, start, CLONE_PREFIX_CHARACTERS)..start])?)
}

/// Tell whether any computed constructor call in a text counts. Takes the text and whether every
/// such call counts. Returns the answer, or why a search stopped.
fn has_counting_constructor_call(view: &str, strict: bool) -> Result<bool, PatternError> {
    for call in compiled(&CONSTRUCTOR_EXEC)?.matches_from(view, 0) {
        if constructor_call_counts(view, call?.start(), strict)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Tell whether source holds a construct that runs code: a sink, a reflective form, code built and
/// run at run time, an obfuscated form, or a computed constructor call that is not a clone's `new`.
/// Strict, for the gate that asks whether kept code is safe to clean on its own: every constructor
/// call counts and the broad run-time forms join. Takes the source and whether the check is strict.
/// Returns the answer, or why a search stopped.
pub fn has_exec_sink(source: &str, strict: bool) -> Result<bool, PatternError> {
    let view = fold_string_concats(source)?;
    if has_sink_call(compiled(&EXEC_SINK)?, &view, Some(&REQUIRE_VM_RUN.walk(&view)?))?
        || compiled(&REFLECTIVE_EXEC)?.is_match(&view)?
        || has_corroborated_dynamic_exec(&view, strict)?
        || has_obfuscated_exec_forms(&view)?
    {
        return Ok(true);
    }
    has_counting_constructor_call(&view, strict)
}

/// Tell whether something in source runs, rather than merely decodes: a decode primitive counts only
/// beside a command runner. Takes the source. Returns the answer, or why a search stopped.
pub fn has_exec_sink_beyond_decoding(source: &str) -> Result<bool, PatternError> {
    let view = fold_string_concats(source)?;
    if has_sink_call(compiled(&EXEC_SINK_NO_DECODE)?, &view, Some(&REQUIRE_VM_RUN.walk(&view)?))?
        || compiled(&REFLECTIVE_EXEC)?.is_match(&view)?
        || has_corroborated_dynamic_exec(&view, false)?
        || has_obfuscated_exec_forms(&view)?
        || has_counting_constructor_call(&view, false)?
    {
        return Ok(true);
    }
    Ok(has_sink_call(compiled(&DECODE_PRIMITIVE)?, &view, None)? && runs_a_command(&view)?)
}

/// Tell whether source holds a numeric array literal consumed as character codes. Takes the source.
/// Returns the answer, or why a search stopped.
pub fn is_charcode_shuffler(source: &str) -> Result<bool, PatternError> {
    Ok(compiled(&NUM_ARRAY)?.is_match(source)? && compiled(&CHARCODE_CONSUMER)?.is_match(source)?)
}
