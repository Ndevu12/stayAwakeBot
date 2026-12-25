//! Changes one value in JSON-with-comments text and carries every other byte through untouched.

use crate::characters::{is_line_boundary, is_space};
use crate::jsonc::code_only;
use crate::patterns::{escape, Found, Pattern, PatternError};

const STRING: &str = r#""(?:[^"\\]|\\.)*""#;
const NUMBER: &str = r"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?";

/// One value put at one key, and the literal that was there before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub key: String,
    pub value: String,
    pub was: Option<String>,
}

impl Edit {
    /// Tell whether the edit adds a key that was not there.
    pub fn adds(&self) -> bool {
        self.was.is_none()
    }
}

pub(crate) fn literal_at(key: &str) -> Result<Pattern, PatternError> {
    Pattern::new(&format!(r#"("{}"\s*:\s*)({STRING}|true|false|null|{NUMBER})"#, escape(key)))
}

/// Read the literal a key holds, none for an absent key or one holding a structure.
pub fn value_at(text: &str, key: &str) -> Result<Option<String>, PatternError> {
    let code = code_only(text);
    Ok(literal_at(key)?.search(&code)?.and_then(|found| found.group(2).map(String::from)))
}

/// Set a key that appears at most once to a new literal, adding it at the end of the object when absent.
pub fn set_value(text: &str, key: &str, value: &str) -> Result<Option<(String, Edit)>, PatternError> {
    let code = code_only(text);
    let found: Vec<Found<'_>> = literal_at(key)?.find_all(&code)?;
    match found.as_slice() {
        [] => Ok(append_key(text, key, value)),
        [one] => {
            let (start, end) = one.group_span(2).unwrap_or((one.end(), one.end()));
            let was = &code[start..end];
            if was == value {
                return Ok(None);
            }
            let edited = format!("{}{value}{}", &text[..start], &text[end..]);
            Ok(Some((edited, Edit { key: key.into(), value: value.into(), was: Some(was.into()) })))
        }
        _ => Ok(None),
    }
}

/// Add a key at the end of a text that is one object from its first character to its end.
pub fn append_key(text: &str, key: &str, value: &str) -> Option<(String, Edit)> {
    let code = code_only(text);
    let body = code.trim_end_matches(is_space);
    if !body.starts_with('{') || !body.ends_with('}') {
        return None;
    }
    let entry = format!("\"{key}\": {value}");
    let edit = Edit { key: key.into(), value: value.into(), was: None };
    let closing = body.len() - 1;
    let last_code = code[..closing].trim_end_matches(is_space).len();
    if last_code == 0 {
        return None;
    }
    let before = code.as_bytes()[last_code - 1];
    if before == b'{' {
        return Some((format!("{}\n  {entry}\n{}", &text[..last_code], &text[closing..]), edit));
    }
    let separator = if before == b',' { "" } else { "," };
    let indent = indent_of(text, &code, 1, closing);
    let mut tail = text[last_code..closing].to_string();
    if !tail.ends_with('\n') {
        tail.push('\n');
    }
    Some((format!("{}{separator}{tail}{indent}{entry}\n{}", &text[..last_code], &text[closing..]), edit))
}

/// Find the indentation of the first line between two positions holding more than a comment.
fn indent_of(text: &str, code: &str, from: usize, to: usize) -> String {
    let mut line_start = from;
    for (at, ch) in code[from..to].char_indices().map(|(at, ch)| (at + from, ch)).chain([(to, '\n')]) {
        if !is_line_boundary(ch) {
            continue;
        }
        let line = &code[line_start..at];
        let content = line.trim_matches(is_space);
        let lead = line.len() - line.trim_start_matches(is_space).len();
        let start = line_start;
        line_start = at + ch.len_utf8();
        if content.is_empty() || ["//", "/*", "*"].iter().any(|opening| content.starts_with(opening)) {
            continue;
        }
        let indent: String = text[start..start + lead]
            .char_indices()
            .map(|(offset, original)| if code.as_bytes()[start + offset] == text.as_bytes()[start + offset] { original } else { ' ' })
            .collect();
        return if indent.is_empty() { "  ".into() } else { indent };
    }
    "  ".into()
}

/// Set the one true or false member of a name inside the object at a key to a new value.
pub fn set_member(text: &str, key: &str, member: &str, value: &str) -> Result<Option<(String, Edit)>, PatternError> {
    let Some(opened) = Pattern::new(&format!(r#""{}"\s*:\s*\{{"#, escape(key)))?.search(text)? else { return Ok(None) };
    let mut depth = 0usize;
    let mut end = None;
    for (index, byte) in text.as_bytes().iter().enumerate().skip(opened.end() - 1) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(index);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end else { return Ok(None) };
    let inside = &text[opened.end()..end];
    let found = Pattern::new(&format!(r#"("{}"\s*:\s*)(true|false)"#, escape(member)))?.find_all(inside)?;
    let [one] = found.as_slice() else { return Ok(None) };
    let Some((start, stop)) = one.group_span(2) else { return Ok(None) };
    let was = &inside[start..stop];
    if was == value {
        return Ok(None);
    }
    let (start, stop) = (opened.end() + start, opened.end() + stop);
    let edited = format!("{}{value}{}", &text[..start], &text[stop..]);
    Ok(Some((edited, Edit { key: format!("{key}.{member}"), value: value.into(), was: Some(was.into()) })))
}
