//! Small text helpers the grading shares: shell word splitting, program names, Python's strip, and
//! a compiled pattern's handle.

use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::invocation::{is_assignment, program_name};
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::shell_words::{split, Splitting};

/// Borrow a pattern built once, or why it could not be built. Takes the pattern. Returns it.
pub fn compiled(pattern: &'static LazyLock<Result<Pattern, PatternError>>) -> Result<&'static Pattern, PatternError> {
    pattern.as_ref().map_err(Clone::clone)
}

/// Trim whitespace from both ends as Python's `str.strip()` does. Takes the text. Returns it.
pub fn trimmed(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// Give a range of characters as text, empty when the range is. Takes the characters and the range.
/// Returns the text.
pub fn text_of(chars: &[char], from: usize, to: usize) -> String {
    let to = to.min(chars.len());
    if from >= to { String::new() } else { chars[from..to].iter().collect() }
}

/// Give a program word's comparable name, as main's `_program_name` does. Takes the word. Returns
/// the name.
pub fn name_of(word: &str) -> String {
    program_name(SurrogateStr::from(word)).with_surrogates_replaced()
}

/// Hold words in the invocation resolver's text form. Takes the words. Returns them.
pub fn as_words(argv: &[String]) -> Vec<SurrogateText> {
    argv.iter().map(|word| SurrogateText::from(word.as_str())).collect()
}

/// Split a command line into words by the shell's quoting, as `shlex.split` does, falling back to
/// whitespace when a quote is left open. Takes the line. Returns the words.
pub fn split_command(line: &str) -> Vec<String> {
    match split(line, Splitting { operators: false, comments: false }) {
        Ok(words) => words.iter().map(SurrogateText::with_surrogates_replaced).collect(),
        Err(_) => line.split(is_space).filter(|word| !word.is_empty()).map(String::from).collect(),
    }
}

/// Remove the leading `NAME=value` assignments of a command position, a value ending at whitespace
/// outside quotes and brackets. Takes the text. Returns what is left, empty when that was all.
pub fn strip_assignments(piece: &str) -> String {
    let mut piece = piece.to_string();
    while is_assignment(SurrogateStr::from(piece.as_str())) {
        let chars: Vec<char> = piece.chars().collect();
        let mut i = chars.iter().position(|c| *c == '=').map_or(chars.len(), |at| at + 1);
        let (mut depth, mut quote) = (0i64, None::<char>);
        while i < chars.len() {
            let ch = chars[i];
            if let Some(open) = quote {
                if ch == open {
                    quote = None;
                }
            } else if matches!(ch, '\'' | '"' | '`') {
                quote = Some(ch);
            } else if ch == '(' || ch == '[' {
                depth += 1;
            } else if ch == ')' || ch == ']' {
                depth -= 1;
            } else if is_space(ch) && depth <= 0 {
                break;
            }
            i += 1;
        }
        piece = trimmed(&text_of(&chars, i, chars.len())).to_string();
    }
    piece
}
