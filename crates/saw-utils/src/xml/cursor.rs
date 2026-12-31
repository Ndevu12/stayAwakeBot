//! A position in a document's text, and the steps that read bytes, names and references from it.

use std::ops::Range;

use super::chars::{is_document_char, is_space_byte};
use super::XmlError;

/// What a reading step gives: its value, or why the text is not well-formed.
pub(super) type Step<T> = Result<T, XmlError>;

/// Give the error for a text that is not well-formed, with why.
pub(super) fn malformed<T>(reason: &'static str) -> Step<T> {
    Err(XmlError::NotWellFormed(reason))
}

/// A position in a range of the document's text.
#[derive(Clone)]
pub(super) struct Cursor<'t> {
    text: &'t str,
    pos: usize,
    end: usize,
}

impl<'t> Cursor<'t> {
    /// Start at the beginning of a text.
    pub(super) fn new(text: &'t str) -> Self {
        Cursor { text, pos: 0, end: text.len() }
    }

    /// Start at the beginning of a range of a text.
    pub(super) fn over(text: &'t str, range: Range<usize>) -> Self {
        Cursor { text, pos: range.start, end: range.end }
    }

    pub(super) fn pos(&self) -> usize {
        self.pos
    }

    /// Give the text from here to the end of the range.
    pub(super) fn rest(&self) -> &'t str {
        &self.text[self.pos..self.end]
    }

    /// Give the text between two positions.
    pub(super) fn slice(&self, start: usize, end: usize) -> &'t str {
        &self.text[start..end]
    }

    pub(super) fn at_end(&self) -> bool {
        self.pos >= self.end
    }

    /// Give the byte here. Gives an error at the end.
    pub(super) fn byte(&self) -> Step<u8> {
        if self.at_end() { malformed("unexpected end of text") } else { Ok(self.text.as_bytes()[self.pos]) }
    }

    /// Give the byte after this one. Gives an error at the end.
    pub(super) fn next_byte(&self) -> Step<u8> {
        if self.pos + 1 >= self.end { malformed("unexpected end of text") } else { Ok(self.text.as_bytes()[self.pos + 1]) }
    }

    pub(super) fn advance(&mut self, count: usize) {
        self.pos += count;
    }

    pub(super) fn starts_with(&self, prefix: &[u8]) -> bool {
        self.text.as_bytes()[self.pos..self.end].starts_with(prefix)
    }

    /// Step over one expected byte. Gives an error for any other byte.
    pub(super) fn expect_byte(&mut self, expected: u8) -> Step<()> {
        if self.byte()? != expected {
            return malformed("unexpected character");
        }
        self.advance(1);
        Ok(())
    }

    /// Step over a byte when it is the one given, and tell whether it was.
    pub(super) fn take_byte(&mut self, expected: u8) -> bool {
        let found = self.byte().is_ok_and(|byte| byte == expected);
        if found {
            self.advance(1);
        }
        found
    }

    /// Step over an expected text. Gives an error when the text here differs.
    pub(super) fn expect_text(&mut self, expected: &[u8]) -> Step<()> {
        if !self.starts_with(expected) {
            return malformed("unexpected text");
        }
        self.advance(expected.len());
        Ok(())
    }

    /// Step over the bytes a test accepts, and give the text stepped over.
    pub(super) fn take_bytes(&mut self, accepts: impl Fn(u8) -> bool) -> &'t str {
        let start = self.pos;
        self.skip_bytes(accepts);
        self.slice_from(start)
    }

    pub(super) fn skip_bytes(&mut self, accepts: impl Fn(u8) -> bool) {
        while !self.at_end() && accepts(self.text.as_bytes()[self.pos]) {
            self.advance(1);
        }
    }

    /// Step over the characters a test accepts, each one allowed in a document, and give the text
    /// stepped over. The test sees the cursor at the character.
    pub(super) fn take_chars(&mut self, accepts: impl Fn(&Cursor<'t>, char) -> bool) -> Step<&'t str> {
        let start = self.pos;
        self.skip_chars(accepts)?;
        Ok(self.slice_from(start))
    }

    /// Step over the characters a test accepts, each one allowed in a document. Gives an error at a
    /// character no document may hold.
    pub(super) fn skip_chars(&mut self, accepts: impl Fn(&Cursor<'t>, char) -> bool) -> Step<()> {
        let rest: &'t str = &self.text[self.pos..self.end];
        for ch in rest.chars() {
            if !is_document_char(ch) {
                return malformed("a character no XML document may hold");
            } else if accepts(self, ch) {
                self.advance(ch.len_utf8());
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Step to the first of two bytes. Gives an error when neither follows.
    pub(super) fn advance_to_either(&mut self, first: u8, second: u8) -> Step<()> {
        match self.text.as_bytes()[self.pos..self.end].iter().position(|&byte| byte == first || byte == second) {
            Some(offset) => {
                self.advance(offset);
                Ok(())
            }
            None => malformed("unexpected end of text"),
        }
    }

    /// Give the text from a position up to here.
    pub(super) fn slice_from(&self, start: usize) -> &'t str {
        &self.text[start..self.pos]
    }

    pub(super) fn at_space(&self) -> bool {
        !self.at_end() && is_space_byte(self.text.as_bytes()[self.pos])
    }

    pub(super) fn skip_spaces(&mut self) {
        while self.at_space() {
            self.advance(1);
        }
    }

    /// Step over white space that must be here. Gives an error when none is.
    pub(super) fn expect_spaces(&mut self) -> Step<()> {
        if self.at_end() {
            return malformed("unexpected end of text");
        }
        if !self.at_space() {
            return malformed("white space expected");
        }
        self.skip_spaces();
        Ok(())
    }

    /// Step over `=` with any white space around it. Gives an error when it is missing.
    pub(super) fn equals(&mut self) -> Step<()> {
        self.skip_spaces();
        self.expect_byte(b'=')?;
        self.skip_spaces();
        Ok(())
    }

    /// Step over an opening quote and give it. Gives an error for any other byte.
    pub(super) fn quote(&mut self) -> Step<u8> {
        let byte = self.byte()?;
        if byte != b'\'' && byte != b'"' {
            return malformed("a quote expected");
        }
        self.advance(1);
        Ok(byte)
    }
}
