//! Finds a dropper: a baked, encoded payload that is decoded and then run, as the first argument of a
//! command, module or worker, or as the code argument of a shell or interpreter.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError, escape};

use super::flow::{DECODE, decode_nested_in_exec, decode_variable_names, decoded_variable_reaches_exec, has_encoded_payload};
use super::rebinding::{name_rebound, scope_closed};
use super::scrub::scrubbed;
use super::text_places::{literal_alternation, same_place};
use super::vocabulary::{CP_RUNNERS, DECODE_CALLS, SHELL_CODE_FLAGS, SHELL_INTERPRETERS};
use crate::source_text::{dechunked, without_data_uris};
use saw_utils::patterns::{Compiled, compiled};

const DECODED_AND_RUN: &str = "encoded code that is decoded and run";
const RUN_AS_SHELL_COMMAND: &str = "base64/hex decoded and run as a shell command (sh/bash/cmd/powershell -c)";

/// The first word of each decode call: a file without one holds no dropper.
static DECODE_ANCHOR: Compiled = LazyLock::new(|| {
    let mut anchors: Vec<String> = DECODE_CALLS.iter().map(|name| name.split('.').next().unwrap_or_default().to_ascii_lowercase()).collect();
    anchors.sort();
    anchors.dedup();
    Pattern::ignoring_case(&anchors.iter().map(|anchor| escape(anchor)).collect::<Vec<_>>().join("|"))
});

/// The heads of the three shell forms: a runner given an interpreter and an argument list holding
/// a code flag, an array of that shape, and a runner given one command line with a code flag.
static ARGV_HEAD: LazyLock<String> = LazyLock::new(|| {
    [r"(?<![.\w$])", &runner_group(), r#"\s*\(\s*['\"]"#, &interpreter(), r#"['\"]\s*,\s*\[[^\]\n]{0,120}?"#, r#"['\"]"#, &flag_group(), r#"['\"]\s*,\s*"#].concat()
});
static INARRAY_HEAD: LazyLock<String> =
    LazyLock::new(|| [r#"\[\s*['\"]"#, &interpreter(), r#"['\"]\s*,\s*[^\]\n]{0,80}?['\"]"#, &flag_group(), r#"['\"]\s*,\s*"#].concat());
static INLINE_HEAD: LazyLock<String> = LazyLock::new(|| {
    [r"(?<![.\w$])", &runner_group(), r#"\s*\(\s*['\"\x60]\s*"#, &interpreter(), r#"(?:\s+[^\s'\"\x60]{1,20})?\s+"#, &flag_group(), r"\b"].concat()
});

const IDENT: &str = r"([A-Za-z_$][\w$]*)";
/// Main writes this \s*(?:\.\s*\w+\s*\([^)\n]{0,80}\)){0,4}\s*[,\]], whose two runs of spaces sit
/// side by side when no call follows, costing the square of the spaces under every head that
/// reaches them. Taking the second run only after a call tries the same ends in the same order.
const VAR_TAIL: &str = r"\s*(?:(?:\.\s*\w+\s*\([^)\n]{0,80}\)){1,4}\s*)?[,\]]";

static SHELL_ARGV_NESTED: Compiled = LazyLock::new(|| Pattern::ignoring_case(&[ARGV_HEAD.as_str(), &DECODE].concat()));
static SHELL_INARRAY_NESTED: Compiled = LazyLock::new(|| Pattern::ignoring_case(&[INARRAY_HEAD.as_str(), &DECODE].concat()));
static SHELL_INLINE_NESTED: Compiled =
    LazyLock::new(|| Pattern::ignoring_case(&[INLINE_HEAD.as_str(), r#"[^'\"\x60\n]{0,80}['\"]?\s*(?:\+|\$\{)\s*"#, &DECODE].concat()));
static SHELL_ARGV_VAR: Compiled = LazyLock::new(|| Pattern::ignoring_case(&[ARGV_HEAD.as_str(), IDENT, VAR_TAIL].concat()));
static SHELL_INARRAY_VAR: Compiled = LazyLock::new(|| Pattern::ignoring_case(&[INARRAY_HEAD.as_str(), IDENT, VAR_TAIL].concat()));
static SHELL_INLINE_VAR: Compiled =
    LazyLock::new(|| Pattern::ignoring_case(&[INLINE_HEAD.as_str(), r#"[^'\"\x60\n]{0,80}(?:['\"]\s*\+\s*|\$\{\s*)"#, IDENT].concat()));

/// Write the runner names, longest first.
fn runner_group() -> String {
    literal_alternation(&CP_RUNNERS)
}

/// Write an interpreter, alone or as the last part of a path.
fn interpreter() -> String {
    r#"(?:[^'\"\x60\s]{0,80}[/\\])?"#.to_string() + &literal_alternation(&SHELL_INTERPRETERS)
}

/// Write the code flags, longest first.
fn flag_group() -> String {
    literal_alternation(&SHELL_CODE_FLAGS)
}


/// Find a dropper in source: a baked payload that is decoded and then run. Takes the source.
/// Returns why it is a dropper, or None, or why a search stopped.
pub fn detect_dropper(source: &str) -> Result<Option<&'static str>, PatternError> {
    if source.is_empty() || !compiled(&DECODE_ANCHOR)?.is_match(source)? {
        return Ok(None);
    }
    dropper_forms(source)
}

/// Run every dropper form without the decode-word prefilter, which every form implies. Takes the
/// source. Returns why it is a dropper, or None, or why a search stopped.
pub fn dropper_forms(source: &str) -> Result<Option<&'static str>, PatternError> {
    if decode_nested_in_exec(source)? {
        return Ok(Some(DECODED_AND_RUN));
    }
    let baked = has_encoded_payload(&dechunked(&without_data_uris(source)?)?)?;
    if baked && decoded_variable_reaches_exec(source)? {
        return Ok(Some(DECODED_AND_RUN));
    }
    let kept = scrubbed(source, false);
    for nested in [&SHELL_ARGV_NESTED, &SHELL_INARRAY_NESTED, &SHELL_INLINE_NESTED] {
        if compiled(nested)?.is_match(&kept)? {
            return Ok(Some(RUN_AS_SHELL_COMMAND));
        }
    }
    if baked && decoded_variable_reaches_shell(source)? {
        return Ok(Some(RUN_AS_SHELL_COMMAND));
    }
    Ok(None)
}

/// Tell whether a variable assigned a decode reaches a shell's code argument in scope. The shell
/// form is matched with strings kept, since its interpreter and flag are strings; the binding and
/// scope are checked with strings blanked, at the same character positions.
fn decoded_variable_reaches_shell(source: &str) -> Result<bool, PatternError> {
    let kept = scrubbed(source, false);
    let blanked = scrubbed(source, true);
    let names = decode_variable_names(&blanked)?;
    if names.is_empty() {
        return Ok(false);
    }
    for form in [&SHELL_ARGV_VAR, &SHELL_INARRAY_VAR, &SHELL_INLINE_VAR] {
        for sink in compiled(form)?.matches_from(&kept, 0) {
            let sink = sink?;
            let name = sink.group(1).unwrap_or_default();
            if !names.iter().any(|known| known == name) {
                continue;
            }
            let at = same_place(&kept, sink.start(), &blanked);
            let Some(assigned) = last_decode_assignment_before(&blanked, name, at)? else { continue };
            let gap = &blanked[assigned..at];
            if name_rebound(gap, &escape(name))? || scope_closed(gap) {
                continue;
            }
            return Ok(true);
        }
    }
    Ok(false)
}

/// Find the nearest assignment of a decode to a name before a position. Takes the source with
/// strings blanked, the name and the byte position. Returns where that assignment ends, or None, or
/// why a search stopped.
fn last_decode_assignment_before(view: &str, name: &str, before: usize) -> Result<Option<usize>, PatternError> {
    let assignment = Pattern::new(&[r"(?:(?:const|let|var)\s+)?(?<![.\w$])", &escape(name), r"\s*=(?!=)\s*", &DECODE].concat())?;
    let mut last = None;
    for found in assignment.matches_from(&view[..before], 0) {
        last = Some(found?.end());
    }
    Ok(last)
}

