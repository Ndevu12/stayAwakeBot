//! Names, prefixed names and character and entity references, read at a cursor.

use super::chars::{is_document_char, is_name_byte, is_name_char, is_name_start, starts_as_name};
use super::cursor::{malformed, Cursor, Step};

/// A reference read from `&...;`: a character, or the name of an entity.
pub(super) enum Reference<'t> {
    Char(char),
    Entity(&'t str),
}

impl<'t> Cursor<'t> {
    /// Read a character or entity reference here. Gives None for no well-formed one.
    pub(super) fn reference(&mut self) -> Option<Reference<'t>> {
        if !self.take_byte(b'&') {
            return None;
        }
        let reference = if self.take_byte(b'#') {
            let (digits, radix) = if self.take_byte(b'x') {
                (self.take_bytes(|byte| byte.is_ascii_hexdigit()), 16)
            } else {
                (self.take_bytes(|byte| byte.is_ascii_digit()), 10)
            };
            let ch = char::from_u32(u32::from_str_radix(digits, radix).ok()?)?;
            if !is_document_char(ch) {
                return None;
            }
            Reference::Char(ch)
        } else {
            match self.name().ok()? {
                "quot" => Reference::Char('"'),
                "amp" => Reference::Char('&'),
                "apos" => Reference::Char('\''),
                "lt" => Reference::Char('<'),
                "gt" => Reference::Char('>'),
                name => Reference::Entity(name),
            }
        };
        self.expect_byte(b';').ok()?;
        Some(reference)
    }

    /// Read a name here. Gives an error for none.
    pub(super) fn name(&mut self) -> Step<&'t str> {
        let start = self.pos();
        self.skip_name()?;
        let name = self.slice_from(start);
        if name.is_empty() { malformed("a name expected") } else { Ok(name) }
    }

    /// Step over a name here, which may be empty. Gives an error at a first character no name may
    /// start with.
    pub(super) fn skip_name(&mut self) -> Step<()> {
        let rest = self.rest();
        let mut chars = rest.chars();
        if let Some(first) = chars.next() {
            if !is_name_start(first) {
                return malformed("a name starts with a character no name may start with");
            }
            self.advance(first.len_utf8());
        }
        for ch in chars {
            if !is_name_char(ch) {
                break;
            }
            self.advance(ch.len_utf8());
        }
        Ok(())
    }

    /// Read a name with an optional prefix here: the prefix, empty for none, and the local name.
    /// Gives an error for a name that is not well-formed.
    pub(super) fn qualified_name(&mut self) -> Step<(&'t str, &'t str)> {
        let start = self.pos();
        let mut colon = None;
        while !self.at_end() {
            let byte = self.rest().as_bytes()[0];
            if byte < 128 {
                if byte == b':' {
                    if colon.is_some() {
                        return malformed("a name holds two colons");
                    }
                    colon = Some(self.pos());
                    self.advance(1);
                } else if is_name_byte(byte) {
                    self.advance(1);
                } else {
                    break;
                }
            } else {
                match self.rest().chars().next() {
                    Some(ch) if is_name_char(ch) => self.advance(ch.len_utf8()),
                    _ => break,
                }
            }
        }
        let (prefix, local) = match colon {
            Some(colon) => (self.slice(start, colon), self.slice_from(colon + 1)),
            None => (self.slice(start, start), self.slice_from(start)),
        };
        if (!prefix.is_empty() && !starts_as_name(prefix)) || !starts_as_name(local) {
            return malformed("a name starts with a character no name may start with");
        }
        Ok((prefix, local))
    }
}
