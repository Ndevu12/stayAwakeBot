//! Reads JSON with comments and trailing commas, and finds where a key or value sits in it.

use saw_model::data_value::Value;
use saw_model::json_reader::{JsonError, loads};
use saw_model::python_text::exception::PythonException;

const BYTE_ORDER_MARK: char = '\u{feff}';
mod locating;

pub use locating::{line_of_entry, line_of_key, object_spans};

/// Return the position just past a string. Takes the text and the position of its opening quote.
/// Returns the position past its closing quote, or the end of the text when it never closes.
fn string_end(text: &[u8], opening_quote: usize) -> usize {
    let mut index = opening_quote + 1;
    let closing = find_byte(text, b'"', index, text.len());
    if let Some(closing) = closing
        && find_byte(text, b'\\', index, closing).is_none()
    {
        return closing + 1;
    }
    loop {
        let Some(found) = (index..text.len()).find(|at| matches!(text[*at], b'"' | b'\\')) else { return text.len() };
        if text[found] == b'"' {
            return found + 1;
        }
        index = found + 2;
    }
}

fn find_byte(text: &[u8], byte: u8, from: usize, to: usize) -> Option<usize> {
    if from >= to.min(text.len()) {
        return None;
    }
    text[from..to.min(text.len())].iter().position(|found| *found == byte).map(|at| from + at)
}

fn find_text(text: &[u8], needle: &[u8], from: usize, to: usize) -> Option<usize> {
    let to = to.min(text.len());
    if needle.is_empty() || from > to || to - from < needle.len() {
        return None;
    }
    (from..=to - needle.len()).find(|at| &text[*at..*at + needle.len()] == needle)
}

/// Blank every comment out of JSONC text, byte for byte. Takes the text. Returns text of the same
/// length in bytes in which each byte of a `//` or `/* */` comment outside a string is a space and
/// each newline inside a block comment is kept. An unterminated block comment is blanked to the end.
pub fn code_only(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut code = bytes.to_vec();
    let mut index = 0;
    while let Some(start) = (index..bytes.len()).find(|at| matches!(bytes[*at], b'"' | b'/')) {
        if bytes[start] == b'"' {
            index = string_end(bytes, start);
            continue;
        }
        let end = match bytes.get(start + 1) {
            Some(b'/') => find_byte(bytes, b'\n', start, bytes.len()).unwrap_or(bytes.len()),
            Some(b'*') => find_text(bytes, b"*/", start + 2, bytes.len()).map_or(bytes.len(), |close| close + 2),
            _ => {
                index = start + 1;
                continue;
            }
        };
        for byte in &mut code[start..end] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        index = end;
    }
    String::from_utf8(code).unwrap_or_else(|_| text.to_string())
}

/// Drop each comma followed only by white space and then `}` or `]`. Takes comment-free text.
/// Returns the text with those commas removed, commas inside strings kept.
fn without_trailing_commas(code: &str) -> String {
    let bytes = code.as_bytes();
    let mut kept = Vec::with_capacity(bytes.len());
    let mut kept_from = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            index = string_end(bytes, index);
            continue;
        }
        if bytes[index] == b',' {
            let rest = code[index + 1..].trim_start_matches(saw_model::python_text::characters::is_space);
            if rest.starts_with('}') || rest.starts_with(']') {
                kept.extend_from_slice(&bytes[kept_from..index]);
                kept_from = index + 1;
            }
        }
        index += 1;
    }
    kept.extend_from_slice(&bytes[kept_from..]);
    String::from_utf8(kept).unwrap_or_else(|_| code.to_string())
}

/// Read a JSON-with-comments document as main does. Takes its text, which may open with a
/// byte-order mark. Returns the value, None for text that is not such a document, or the error
/// main raises past its JSONDecodeError handling.
pub fn load_jsonc(text: &str) -> Result<Option<Value>, JsonError> {
    let text = text.strip_prefix(BYTE_ORDER_MARK).unwrap_or(text);
    for attempt in [text.to_string(), without_trailing_commas(&code_only(text))] {
        match loads(&attempt) {
            Err(error) if error.exception() == PythonException::JSONDecodeError => {}
            read => return read.map(Some),
        }
    }
    Ok(None)
}
