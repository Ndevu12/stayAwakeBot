//! Holds the characters of a YAML text and the position the scanner has reached in them.

use super::error::{Mark, YamlError};

/// The characters of a YAML text, ended by a NUL, with the position reached.
pub struct Reader {
    chars: Vec<char>,
    pointer: usize,
    line: usize,
    column: usize,
}

impl Reader {
    /// Prepare a text for scanning. Takes the text. Returns the reader, or the error for the first
    /// character YAML does not allow.
    pub fn new(text: &str) -> Result<Reader, YamlError> {
        let mut chars: Vec<char> = text.chars().collect();
        if let Some(position) = chars.iter().position(|ch| !is_allowed(*ch)) {
            return Err(YamlError::unacceptable_character(chars[position], position));
        }
        chars.push('\0');
        Ok(Reader { chars, pointer: 0, line: 0, column: 0 })
    }

    /// Return a character ahead of the position. Takes how far ahead. Returns it, NUL past the end.
    pub fn peek(&self, ahead: usize) -> char {
        self.chars.get(self.pointer + ahead).copied().unwrap_or('\0')
    }

    /// Return the characters starting at the position. Takes how many. Returns them as text.
    pub fn prefix(&self, length: usize) -> String {
        let end = (self.pointer + length).min(self.chars.len());
        self.chars[self.pointer..end].iter().collect()
    }

    /// Tell whether the text at the position starts with three given characters. Takes them.
    /// Returns the answer.
    pub fn starts_with(&self, expected: &str) -> bool {
        expected.chars().enumerate().all(|(ahead, ch)| self.peek(ahead) == ch)
    }

    /// Move the position forward, counting lines and columns. Takes how many characters.
    pub fn forward(&mut self, length: usize) {
        for _ in 0..length {
            let Some(&ch) = self.chars.get(self.pointer) else { return };
            self.pointer += 1;
            if matches!(ch, '\n' | '\u{85}' | '\u{2028}' | '\u{2029}') || (ch == '\r' && self.peek(0) != '\n') {
                self.line += 1;
                self.column = 0;
            } else if ch != '\u{FEFF}' {
                self.column += 1;
            }
        }
    }

    /// Return the mark of the position. Returns it.
    pub fn mark(&self) -> Mark {
        Mark { index: self.pointer, line: self.line, column: self.column }
    }

    /// Return the index of the position. Returns it.
    pub fn index(&self) -> usize {
        self.pointer
    }

    /// Return the line of the position, counted from zero. Returns it.
    pub fn line(&self) -> usize {
        self.line
    }

    /// Return the column of the position, counted from zero. Returns it.
    pub fn column(&self) -> usize {
        self.column
    }

    /// Return every character of the text, NUL last. Returns them.
    pub fn chars(&self) -> &[char] {
        &self.chars
    }
}

/// Tell whether YAML allows a character in a text. Takes the character. Returns the answer.
fn is_allowed(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r' | '\u{20}'..='\u{7E}' | '\u{85}' | '\u{A0}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

/// Tell whether a character breaks a line. Takes it. Returns the answer.
pub fn is_break(ch: char) -> bool {
    matches!(ch, '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Tell whether a character breaks a line or ends the text. Takes it. Returns the answer.
pub fn is_break_or_end(ch: char) -> bool {
    ch == '\0' || is_break(ch)
}

/// Tell whether a character is a space, a line break or the end. Takes it. Returns the answer.
pub fn is_space_or_end(ch: char) -> bool {
    ch == ' ' || is_break_or_end(ch)
}

/// Tell whether a character is a space, a tab, a line break or the end. Takes it. Returns the answer.
pub fn is_blank_or_end(ch: char) -> bool {
    ch == '\t' || is_space_or_end(ch)
}

/// Tell whether a character may appear in an anchor, a directive name or a tag handle. Takes it.
/// Returns the answer.
pub fn is_word(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '-' || ch == '_'
}
