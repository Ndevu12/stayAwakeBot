//! The errors reading YAML raises, each written as main's YAML library writes it.

use std::fmt;

use crate::data_value::python_text_repr;

/// A position in the text: the character index, and the line and column counted from zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    pub index: usize,
    pub line: usize,
    pub column: usize,
}

/// The Python exception main's loader raises for an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonException {
    YAMLError,
    ValueError,
    KeyError,
    IndexError,
    AttributeError,
    OverflowError,
    TypeError,
    RecursionError,
    BeyondSawLimit,
}

/// Why a YAML text could not be loaded, with the text main's loader shows for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlError {
    exception: PythonException,
    text: String,
}

impl YamlError {
    /// Return the exception main's loader raises. Returns it.
    pub fn exception(&self) -> PythonException {
        self.exception
    }

    /// Tell whether main's loader raises a `yaml.YAMLError`, the error its callers catch. Returns the answer.
    pub fn is_yaml_error(&self) -> bool {
        self.exception == PythonException::YAMLError
    }

    /// Build an error raised past the YAML library. Takes the exception and its text. Returns the error.
    pub(super) fn python(exception: PythonException, text: String) -> YamlError {
        YamlError { exception, text }
    }

    /// Build the error for a character YAML does not allow. Takes the character and its index.
    /// Returns the error.
    pub(super) fn unacceptable_character(ch: char, position: usize) -> YamlError {
        let text = format!(
            "unacceptable character #x{:04x}: special characters are not allowed\n  in \"<unicode string>\", position {position}",
            ch as u32
        );
        YamlError { exception: PythonException::YAMLError, text }
    }

    /// Build an error that points into the text. Takes the text's characters, the context and its
    /// mark, the problem and its mark. Returns the error.
    pub(super) fn marked(source: &[char], context: Option<&str>, context_mark: Option<Mark>, problem: &str, problem_mark: Mark) -> YamlError {
        let mut lines: Vec<String> = Vec::new();
        if let Some(context) = context {
            lines.push(context.to_string());
        }
        if let Some(mark) = context_mark {
            if mark.line != problem_mark.line || mark.column != problem_mark.column {
                lines.push(mark_text(source, mark));
            }
        }
        lines.push(problem.to_string());
        lines.push(mark_text(source, problem_mark));
        YamlError { exception: PythonException::YAMLError, text: lines.join("\n") }
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl std::error::Error for YamlError {}

/// Write a character as Python's `repr` writes it. Takes the character. Returns the quoted text.
pub(super) fn quoted(ch: char) -> String {
    python_text_repr(&ch.to_string())
}

/// Write where a mark points, with the line it points into. Takes the text's characters and the
/// mark. Returns the text.
fn mark_text(source: &[char], mark: Mark) -> String {
    format!("  in \"<unicode string>\", line {}, column {}:\n{}", mark.line + 1, mark.column + 1, snippet(source, mark.index))
}

/// Write the line a position falls in, cut to about 75 characters, with a caret under the
/// position. Takes the text's characters and the position. Returns the two lines.
fn snippet(source: &[char], pointer: usize) -> String {
    let ends_line = |ch: char| matches!(ch, '\0' | '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}');
    let (mut head, mut start) = ("", pointer);
    while start > 0 && !ends_line(source[start - 1]) {
        start -= 1;
        if pointer - start > 36 {
            head = " ... ";
            start += 5;
            break;
        }
    }
    let (mut tail, mut end) = ("", pointer);
    while end < source.len() && !ends_line(source[end]) {
        end += 1;
        if end - pointer > 36 {
            tail = " ... ";
            end -= 5;
            break;
        }
    }
    let line: String = source.get(start..end).map(|chars| chars.iter().collect()).unwrap_or_default();
    format!("    {head}{line}{tail}\n{}^", " ".repeat(4 + pointer - start + head.len()))
}
