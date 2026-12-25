//! The state of one read: the text, the depth of tomllib's call stack, and the helpers its
//! grammar shares for skipping characters and naming errors.

use std::cell::Cell;

use crate::read_error::ReadErrorKind;
use crate::text_forms::quoted_text;

use super::{MAX_FRAMES, TomlError};

/// The answer of one step of the read.
pub type Parsed<T> = Result<T, TomlError>;

/// Spaces and tabs.
pub const SPACES: &[u8] = b" \t";
/// Spaces, tabs and line feeds.
pub const SPACES_AND_NEWLINES: &[u8] = b" \t\n";
/// The characters of a bare key.
pub const BARE_KEY_CHARACTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";

/// Tell whether a character is an ASCII control character tomllib refuses in a one-line string or a
/// comment: every control character but a tab. Takes it. Returns the answer.
pub fn illegal_in_line(ch: char) -> bool {
    (ch < ' ' && ch != '\t') || ch == '\x7f'
}

/// Tell whether a character is one tomllib refuses in a multi-line string: every control character
/// but a tab and a line feed. Takes it. Returns the answer.
pub fn illegal_in_lines(ch: char) -> bool {
    illegal_in_line(ch) && ch != '\n'
}

/// One read of a text, positions counted in bytes.
pub struct Reader<'s> {
    pub source: &'s str,
    frames: Cell<usize>,
}

/// One of tomllib's Python functions running, counted on the stack until it returns.
pub struct Frame<'r> {
    frames: &'r Cell<usize>,
}

impl Drop for Frame<'_> {
    fn drop(&mut self) {
        self.frames.set(self.frames.get() - 1);
    }
}

impl<'s> Reader<'s> {
    /// Start a read. Takes the text, its CRLF line ends already written as LF. Returns the self.
    pub fn new(source: &'s str) -> Reader<'s> {
        Reader { source, frames: Cell::new(1) }
    }

    /// Read the character at a position. Takes the position. Returns it, None past the end.
    pub fn at(&self, position: usize) -> Option<char> {
        self.source.get(position..).and_then(|rest| rest.chars().next())
    }

    /// Tell whether the text continues with a piece at a position. Takes the position and the
    /// piece. Returns the answer.
    pub fn continues_with(&self, position: usize, piece: &str) -> bool {
        self.source.get(position..).is_some_and(|rest| rest.starts_with(piece))
    }

    /// Enter one of tomllib's Python functions, one frame deeper as Python's recursion limit counts
    /// it. Returns the frame, which leaves the function when dropped, or the RecursionError Python
    /// raises.
    pub fn enter(&self) -> Parsed<Frame<'_>> {
        self.call_leaf()?;
        self.frames.set(self.frames.get() + 1);
        Ok(Frame { frames: &self.frames })
    }

    /// Call a Python function that calls no other one, as the recursion limit counts it. Returns
    /// nothing, or the RecursionError Python raises.
    pub fn call_leaf(&self) -> Parsed<()> {
        if self.frames.get() + 1 > MAX_FRAMES {
            return Err(TomlError::Raised { exception: ReadErrorKind::RecursionError, text: "maximum recursion depth exceeded".to_string() });
        }
        Ok(())
    }

    /// Raise `TOMLDecodeError` as tomllib does, its message naming the line and column. Takes the
    /// message and the position. Returns the error, or the RecursionError its constructor raises.
    pub fn refused<T>(&self, message: &str, position: usize) -> Parsed<T> {
        self.call_leaf()?;
        let where_it_is = if position >= self.source.len() {
            "end of document".to_string()
        } else {
            let before = &self.source[..position];
            let line = before.matches('\n').count() + 1;
            let column = match before.rfind('\n') {
                None => before.chars().count() + 1,
                Some(newline) => before[newline..].chars().count(),
            };
            format!("line {line}, column {column}")
        };
        Err(TomlError::Decode(format!("{message} (at {where_it_is})")))
    }

    /// Skip the characters of a set, as tomllib's `skip_chars` does. Takes the position and the set
    /// of ASCII characters. Returns the position after them.
    pub fn skip(&self, position: usize, set: &[u8]) -> Parsed<usize> {
        self.call_leaf()?;
        let bytes = self.source.as_bytes();
        let mut position = position;
        while bytes.get(position).is_some_and(|byte| set.contains(byte)) {
            position += 1;
        }
        Ok(position)
    }

    /// Find the next occurrence of a piece, refusing a character of a set before it, as tomllib's
    /// `skip_until` does. Takes the position, the piece, the refused characters and whether a
    /// missing piece is an error. Returns the piece's position, the end when it is missing.
    pub fn skip_until(&self, position: usize, piece: &str, refused: fn(char) -> bool, missing_refused: bool) -> Parsed<usize> {
        let _frame = self.enter()?;
        let found = self.source.get(position..).and_then(|rest| rest.find(piece)).map(|at| position + at);
        let end = match found {
            Some(end) => end,
            None if missing_refused => return self.refused(&format!("Expected {}", quoted_text(piece)), self.source.len()),
            None => self.source.len(),
        };
        let between = self.source.get(position..end).unwrap_or_default();
        if let Some((offset, ch)) = between.char_indices().find(|(_, ch)| refused(*ch)) {
            return self.refused(&format!("Found invalid character {}", quoted_text(&ch.to_string())), position + offset);
        }
        Ok(end)
    }

    /// Skip a comment, as tomllib's `skip_comment` does. Takes the position. Returns the position of
    /// the line end after it, or the position itself when no comment starts there.
    pub fn skip_comment(&self, position: usize) -> Parsed<usize> {
        let _frame = self.enter()?;
        if self.at(position) == Some('#') { self.skip_until(position + 1, "\n", illegal_in_line, false) } else { Ok(position) }
    }

    /// Skip spaces, line ends and comments inside an array. Takes the position. Returns the position
    /// after them.
    pub fn skip_array_spacing(&self, position: usize) -> Parsed<usize> {
        let _frame = self.enter()?;
        let mut position = position;
        loop {
            let before = position;
            position = self.skip(position, SPACES_AND_NEWLINES)?;
            position = self.skip_comment(position)?;
            if position == before {
                return Ok(position);
            }
        }
    }
}

/// Write a key as Python writes a tuple of strings. Takes its parts. Returns the text.
pub fn key_text(key: &[String]) -> String {
    let parts: Vec<String> = key.iter().map(|part| quoted_text(part)).collect();
    if parts.len() == 1 { format!("({},)", parts[0]) } else { format!("({})", parts.join(", ")) }
}
