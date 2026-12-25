//! Small text helpers the grading shares: character ranges, program names, words and assignments.

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::invocation::{is_assignment, program_name};
use saw_utils::program_text::stripped;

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
        piece = stripped(&text_of(&chars, i, chars.len())).to_string();
    }
    piece
}
