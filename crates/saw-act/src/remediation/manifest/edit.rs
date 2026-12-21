//! Rewrites one manifest's text without the named dependencies, when the result is exact.

use std::collections::BTreeSet;

use saw_utils::characters::{is_line_boundary, is_space};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::jsonc::load_jsonc;

use super::DEPENDENCY_FIELDS;

/// Remove the names from every dependency field of one manifest's text, giving None unless the edit is exact.
pub fn drop_from_manifest(text: &str, names: &BTreeSet<SurrogateText>) -> Option<String> {
    let data = load_jsonc(text).ok()??;
    let expected = without_names(&data, names)?;
    let kept: String = lines_with_endings(text)
        .filter(|line| !names.iter().any(|name| is_entry_line(line, name)))
        .collect();
    let out = without_trailing_commas(&kept);
    same_as_read(&loads(&out).ok()?, &expected).then_some(out)
}

/// Tell whether two values read from JSON are equal, counting NaN equal to NaN like main's reader.
fn same_as_read(read: &Value, expected: &Value) -> bool {
    match (read, expected) {
        (Value::Float(left), Value::Float(right)) if left.is_nan() && right.is_nan() => true,
        (Value::List(left), Value::List(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right.iter())
                    .all(|(left, right)| same_as_read(&left, &right))
        }
        (Value::Map(left), Value::Map(right)) => {
            left.len() == right.len()
                && left.iter().all(|(key, value)| {
                    right
                        .iter()
                        .find(|(other, _)| key.same_value(other))
                        .is_some_and(|(_, other)| same_as_read(&value, &other))
                })
        }
        _ => read.same_value(expected),
    }
}

/// Give the manifest's value without the names in its dependency fields, None when it declares none.
fn without_names(data: &Value, names: &BTreeSet<SurrogateText>) -> Option<Value> {
    let mut dropped = false;
    let entries = data.as_map()?.iter().map(|(key, value)| {
        let field = key
            .as_text()
            .is_some_and(|key| DEPENDENCY_FIELDS.contains(&key));
        match value.as_map() {
            Some(deps) if field => {
                let kept: Vec<(Value, Value)> = deps
                    .iter()
                    .filter(|(name, _)| !name.to_surrogate_text().is_some_and(|name| names.contains(&name)))
                    .collect();
                dropped |= kept.len() != deps.len();
                (key, Value::map(kept))
            }
            _ => (key, value),
        }
    });
    let rebuilt = Value::map(entries.collect());
    dropped.then_some(rebuilt)
}

/// Split text into its lines, each with its ending, as `str.splitlines(keepends=True)` does.
fn lines_with_endings(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let mut end = rest.len();
        let mut chars = rest.char_indices().peekable();
        while let Some((at, ch)) = chars.next() {
            if is_line_boundary(ch) {
                end = at + ch.len_utf8();
                if ch == '\r' && chars.peek().is_some_and(|(_, next)| *next == '\n') {
                    end += 1;
                }
                break;
            }
        }
        let (line, after) = rest.split_at(end);
        rest = after;
        Some(line)
    })
}

/// Tell whether a line is one `"name": "version"` entry and nothing else, spaces around.
fn is_entry_line(line: &str, name: &SurrogateText) -> bool {
    let Some(name) = name.as_str() else { return false };
    let rest = line.trim_start_matches(is_space);
    let Some(rest) = rest
        .strip_prefix('"')
        .and_then(|rest| rest.strip_prefix(name))
        .and_then(|rest| rest.strip_prefix('"'))
    else {
        return false;
    };
    let Some(rest) = rest.trim_start_matches(is_space).strip_prefix(':') else {
        return false;
    };
    let Some(rest) = rest.trim_start_matches(is_space).strip_prefix('"') else {
        return false;
    };
    let Some(close) = rest.find('"') else {
        return false;
    };
    let rest = rest[close + 1..].trim_start_matches(is_space);
    rest.strip_prefix(',').unwrap_or(rest).chars().all(is_space)
}

/// Remove every comma that only white space separates from a closing brace or bracket.
fn without_trailing_commas(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (at, ch) in text.char_indices() {
        if ch == ','
            && text[at + 1..]
                .trim_start_matches(is_space)
                .starts_with(['}', ']'])
        {
            continue;
        }
        out.push(ch);
    }
    out
}
