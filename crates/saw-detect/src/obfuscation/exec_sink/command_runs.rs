//! Tells whether a child-process runner is called: a bare `exec(` counts only when its receiver is
//! not a regular expression and was loaded from a command-running module, or decodes its argument.

use saw_utils::characters::is_space;
use saw_utils::patterns::PatternError;

use super::bindings::{Bindings, Places, assignments, ever_loads_a_runner_module, properties, statement_at};
use super::names_a_whole_sink;
use super::patterns::{ASSIGNED_A_REGEXP, BARE_EXEC_CALL, COMMAND_RUNNER, DECODE_PRIMITIVE, REGEXP_RECEIVER};
use crate::taint::text_places::{before_chars, compiled};

/// The characters before a call of `exec` its receiver is looked for in.
const RECEIVER_LOOKBACK: usize = 224;

/// Tell whether a character goes in a JavaScript name as main reads one: an ASCII letter, digit,
/// underscore or dollar.
pub(super) fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
}

/// Give the name a text ends with before a dot, `name .` at its very end. Takes the text. Returns
/// the name, or None.
fn named_receiver(before: &str) -> Option<&str> {
    let before = before.trim_end_matches(is_space);
    let before = before.strip_suffix('.')?.trim_end_matches(is_space);
    let name = &before[before.trim_end_matches(is_ident_char).len()..];
    (!name.is_empty() && !name.starts_with(|ch: char| ch.is_ascii_digit())).then_some(name)
}

/// Give the value the last assignment to a name before a position gives it. Takes the text, the
/// assignments, the name and the byte position. Returns one statement of text, or None.
fn last_value<'v>(view: &'v str, assigned: &Places, name: &str, before: usize) -> Option<&'v str> {
    let latest = assigned.get(name)?.iter().take_while(|(at, _)| *at < before).last()?;
    Some(statement_at(view, latest.1))
}

/// Tell whether a child-process runner is called. Takes the text with comments removed. Returns
/// true at the first call that counts, or why a search stopped.
pub(super) fn runs_a_command(view: &str) -> Result<bool, PatternError> {
    let mut bindings: Option<Bindings> = None;
    for call in compiled(&COMMAND_RUNNER)?.matches_from(view, 0) {
        let call = call?;
        if !names_a_whole_sink(view, call.start(), call.end())? {
            continue;
        }
        if compiled(&BARE_EXEC_CALL)?.is_match_at_start(call.as_str())? {
            let before = &view[before_chars(view, call.start(), RECEIVER_LOOKBACK)..call.start()];
            if compiled(&REGEXP_RECEIVER)?.is_match(before)? {
                continue;
            }
            if let Some(named) = named_receiver(before) {
                if bindings.is_none() {
                    let (assigned, owners) = assignments(view);
                    bindings = Some(Bindings { properties: properties(view)?, assigned, owners });
                }
                let Some(known) = bindings.as_ref() else { continue };
                if let Some(bound) = last_value(view, &known.assigned, named, call.start())
                    && compiled(&ASSIGNED_A_REGEXP)?.is_match_at_start(bound)?
                {
                    continue;
                }
                if !(ever_loads_a_runner_module(view, known, named)? || compiled(&DECODE_PRIMITIVE)?.is_match(statement_at(view, call.end()))?) {
                    continue;
                }
            }
        }
        return Ok(true);
    }
    Ok(false)
}
