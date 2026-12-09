//! Moves through text one character at a time, and answers the positions and character runs the
//! instructions ask about.

use saw_model::python_text::characters::is_word;

use super::{Machine, Stop};
use crate::patterns::program::{Position, Unit};

/// Return the character at a byte position. Takes the text and the position. Returns it, or None
/// at the end.
pub(super) fn char_at(text: &str, at: usize) -> Option<char> {
    text[at..].chars().next()
}

/// Return the byte position after the character at a position. Takes the text and the position.
/// Returns the next position, the end itself at the end.
pub(super) fn next_boundary(text: &str, at: usize) -> usize {
    char_at(text, at).map_or(at, |ch| at + ch.len_utf8())
}

/// Return the byte position of the character before a position. Takes the text and the position,
/// after the start. Returns the position.
pub(super) fn previous_boundary(text: &str, at: usize) -> usize {
    text[..at].char_indices().next_back().map_or(0, |(index, _)| index)
}

/// Step back a number of characters. Takes the text, the position and the count. Returns the
/// position reached, or None when the text holds fewer characters before the position.
pub(super) fn back_by(text: &str, at: usize, count: usize) -> Option<usize> {
    if count == 0 {
        return Some(at);
    }
    text[..at].char_indices().rev().nth(count - 1).map(|(index, _)| index)
}

fn word(ch: Option<char>, unicode: bool) -> bool {
    ch.is_some_and(|ch| if unicode { is_word(ch) } else { ch.is_ascii_alphanumeric() || ch == '_' })
}

impl Machine<'_, '_> {
    /// Tell whether a position is one an instruction accepts. Takes the position kind and the byte
    /// position. Returns the answer.
    pub(super) fn at_position(&self, position: Position, ptr: usize) -> bool {
        let (bytes, end) = (self.text.as_bytes(), self.text.len());
        let around = |unicode| {
            let before = word(self.text[..ptr].chars().next_back(), unicode);
            (before, word(char_at(self.text, ptr), unicode))
        };
        match position {
            Position::Beginning => ptr == 0,
            Position::BeginningOfLine => ptr == 0 || bytes[ptr - 1] == b'\n',
            Position::End => ptr == end || (ptr + 1 == end && bytes[ptr] == b'\n'),
            Position::EndOfLine => ptr == end || bytes[ptr] == b'\n',
            Position::EndOfText => ptr == end,
            Position::Boundary { unicode } => {
                let (before, here) = around(unicode);
                end > 0 && before != here
            }
            Position::NonBoundary { unicode } => {
                let (before, here) = around(unicode);
                before == here
            }
        }
    }

    /// Count how many characters in a row pass a test, as `_sre`'s count does. Takes the test, the
    /// byte position and the most to count. Returns the count and the position after them, or why
    /// the budget ran out.
    pub(super) fn count_units(&mut self, unit: &Unit, mut ptr: usize, most: u64) -> Result<(u64, usize), Stop> {
        let mut count = 0;
        while count < most {
            let Some(ch) = char_at(self.text, ptr) else { break };
            if !unit.matches(ch) {
                break;
            }
            self.tick()?;
            ptr += ch.len_utf8();
            count += 1;
        }
        Ok((count, ptr))
    }
}
