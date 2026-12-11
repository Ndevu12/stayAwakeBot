//! Finds where a key or a value sits in a JSON-with-comments document.

use crate::data_value::Value;
use crate::encodings::surrogate_text::SurrogateText;
use crate::json::reading::loads;
use crate::json::quoting;

use super::{code_only, find_text, string_end};

fn skip_white_space(text: &[u8], mut index: usize, end: usize) -> usize {
    while index < end && matches!(text[index], b' ' | b'\t' | b'\r' | b'\n') {
        index += 1;
    }
    index
}

fn matching_end(text: &[u8], open_at: usize, open: u8, close: u8) -> usize {
    let mut depth = 0i64;
    let mut index = open_at;
    while index < text.len() {
        let byte = text[index];
        if byte == b'"' {
            index = string_end(text, index);
            continue;
        }
        if byte == open {
            depth += 1;
        } else if byte == close {
            depth -= 1;
            if depth == 0 {
                return index + 1;
            }
        }
        index += 1;
    }
    text.len()
}

fn value_span(code: &[u8], key: &str) -> Option<(usize, usize)> {
    let needle = format!("\"{key}\"");
    let mut index = 0;
    while index < code.len() {
        let at = find_text(code, needle.as_bytes(), index, code.len())?;
        let mut after = skip_white_space(code, at + needle.len(), code.len());
        if after < code.len() && code[after] == b':' {
            after = skip_white_space(code, after + 1, code.len());
            if after < code.len() && matches!(code[after], b'{' | b'[') {
                let close = if code[after] == b'{' { b'}' } else { b']' };
                return Some((after, matching_end(code, after, code[after], close)));
            }
        }
        index = at + needle.len();
    }
    None
}

/// Find the object a key holds, or each object the array it holds lists. Takes the document and
/// the key. Returns the `[start, end)` byte spans in order, none when the key holds neither.
pub fn object_spans(text: &str, key: &str) -> Vec<(usize, usize)> {
    let code = code_only(text);
    let code = code.as_bytes();
    let Some((start, end)) = value_span(code, key) else { return Vec::new() };
    if code[start] == b'{' {
        return vec![(start, end)];
    }
    let mut spans = Vec::new();
    let mut index = start + 1;
    while index + 1 < end {
        index = skip_white_space(code, index, end);
        if index + 1 >= end {
            break;
        }
        match code[index] {
            b'{' => {
                let object_end = matching_end(code, index, b'{', b'}');
                spans.push((index, object_end));
                index = object_end;
            }
            b'[' => index = matching_end(code, index, b'[', b']'),
            b'"' => index = string_end(code, index),
            _ => index += 1,
        }
    }
    spans
}

fn holds(code: &str, value: &SurrogateText, at: usize, end: usize) -> bool {
    let forms = match value {
        SurrogateText::Text(value) => {
            let (plain, escaped) = (quoting::quoted(value, false), quoting::quoted(value, true));
            if plain == escaped { vec![plain] } else { vec![plain, escaped] }
        }
        SurrogateText::CodePoints(points) => vec![quoting::quoted_code_points(points, true)],
    };
    if forms.iter().any(|form| code.get(at..).is_some_and(|rest| rest.starts_with(form.as_str())) && at + form.len() <= end) {
        return true;
    }
    let bytes = code.as_bytes();
    if at >= end || bytes.get(at) != Some(&b'"') {
        return false;
    }
    let stop = string_end(bytes, at);
    if stop > end {
        return false;
    }
    code.get(at..stop).and_then(|literal| loads(literal).ok()) == Some(Value::text(value.clone()))
}

fn keys(code: &[u8], key: &str, start: usize, end: usize) -> Vec<(usize, usize)> {
    let needle = format!("\"{key}\"");
    let mut found = Vec::new();
    let mut index = start;
    while index < end {
        let Some(at) = find_text(code, needle.as_bytes(), index, end) else { break };
        let after = skip_white_space(code, at + needle.len(), end);
        if after < end && code[after] == b':' {
            found.push((at, skip_white_space(code, after + 1, end)));
        }
        index = at + needle.len();
    }
    found
}

fn line_at(text: &str, at: usize) -> u64 {
    text.as_bytes()[..at.min(text.len())].iter().filter(|byte| **byte == b'\n').count() as u64 + 1
}

/// Find the line of a key's string value. Takes the document, the key, the value and the span to
/// look in. Returns the 1-based line, or None when the span does not hold the entry. A key holding a
/// lone surrogate is never found.
pub fn line_of_entry(text: &str, key: &SurrogateText, value: &SurrogateText, span: Option<(usize, usize)>) -> Option<u64> {
    let (start, end) = span?;
    let key = key.as_str()?;
    let code = code_only(text);
    let end = end.min(code.len());
    keys(code.as_bytes(), key, start, end).into_iter().find(|(_, after)| holds(&code, value, *after, end)).map(|(_, after)| line_at(text, after))
}

/// Find the line of a key. Takes the document, the key and the span to look in. Returns the 1-based
/// line, or None when the span does not hold it.
pub fn line_of_key(text: &str, key: &str, span: Option<(usize, usize)>) -> Option<u64> {
    let (start, end) = span?;
    let code = code_only(text);
    let end = end.min(code.len());
    keys(code.as_bytes(), key, start, end).first().map(|(at, _)| line_at(text, *at))
}
