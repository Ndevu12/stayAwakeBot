//! Text and attribute values with their references expanded, entities read as content, and line
//! ends made `\n`, each step bounded against an entity that refers to itself.

use std::ops::Range;

use super::builder::Builder;
use super::content::content;
use super::cursor::{malformed, Cursor, Step};
use super::names::Reference;
use super::XmlError;

const MOST_NESTED_ENTITIES: u8 = 10;

/// How deep entities nest at this point, and how many references were met inside the outermost.
#[derive(Default)]
pub(super) struct LoopGuard {
    depth: u8,
    references: u8,
}

impl LoopGuard {
    /// Count a reference and enter the entity it names. Gives an error past the bounds.
    fn enter(&mut self) -> Step<()> {
        if self.depth > 0 {
            if self.references == u8::MAX {
                return malformed("an entity refers to itself");
            }
            self.references += 1;
        }
        if self.depth >= MOST_NESTED_ENTITIES {
            return malformed("an entity refers to itself");
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
        if self.depth == 0 {
            self.references = 0;
        }
    }
}

/// The bytes of a value being built.
#[derive(Default)]
struct Built {
    bytes: Vec<u8>,
}

impl Built {
    /// Add a byte of text, each `\r\n` and lone `\r` made `\n`, told whether the text ends after
    /// it.
    fn push_text_byte(&mut self, byte: u8, at_end: bool) {
        if self.bytes.last() == Some(&b'\r') {
            let last = self.bytes.len() - 1;
            self.bytes[last] = b'\n';
            if at_end && byte == b'\r' {
                self.bytes.push(b'\n');
            } else if byte != b'\n' {
                self.bytes.push(byte);
            }
        } else if at_end && byte == b'\r' {
            self.bytes.push(b'\n');
        } else {
            self.bytes.push(byte);
        }
    }

    /// Add a byte of an attribute value, white space made a space and the `\r` of `\r\n` dropped,
    /// given the byte after it.
    fn push_attribute_byte(&mut self, byte: u8, next: Option<u8>) {
        if byte == b'\r' && next == Some(b'\n') {
            return;
        }
        self.bytes.push(if matches!(byte, b'\n' | b'\r' | b'\t') { b' ' } else { byte });
    }

    fn take(&mut self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut self.bytes)).into_owned()
    }
}

/// One step of text: a plain byte, a character a reference gives, or the value of an entity.
enum Chunk {
    Byte(u8),
    Char(char),
    Entity(Range<usize>),
}

/// Read the next chunk of text. Gives an error for a reference that is not well-formed or names no
/// declared entity.
fn next_chunk(cursor: &mut Cursor<'_>, entities: &[(&str, Range<usize>)]) -> Step<Chunk> {
    let byte = cursor.byte()?;
    if byte != b'&' {
        cursor.advance(1);
        return Ok(Chunk::Byte(byte));
    }
    let start = cursor.pos();
    match cursor.reference() {
        Some(Reference::Char(ch)) => Ok(Chunk::Char(ch)),
        Some(Reference::Entity(name)) => match entities.iter().find(|(declared, _)| *declared == name) {
            Some((_, value)) => Ok(Chunk::Entity(value.clone())),
            None => Err(XmlError::UnknownEntity { name: name.to_string(), offset: start }),
        },
        None => malformed("a reference that is not well-formed"),
    }
}

impl<'t> Builder<'t> {
    /// Add text with its references expanded, an entity's value read as content.
    pub(super) fn expand_text(&mut self, text: &'t str, range: Range<usize>) -> Step<()> {
        if !text.bytes().any(|byte| byte == b'&' || byte == b'\r') {
            return self.append_text(text, range);
        }
        let mut built = Built::default();
        let mut raw_next = false;
        let mut cursor = Cursor::over(self.text, range.clone());
        while !cursor.at_end() {
            match next_chunk(&mut cursor, &self.entities)? {
                Chunk::Byte(byte) if raw_next => {
                    built.bytes.push(byte);
                    raw_next = false;
                }
                Chunk::Byte(byte) => built.push_text_byte(byte, cursor.at_end()),
                Chunk::Char(ch) => {
                    for &byte in ch.encode_utf8(&mut [0; 4]).as_bytes() {
                        if self.guard.depth > 0 {
                            built.push_text_byte(byte, cursor.at_end());
                        } else {
                            built.bytes.push(byte);
                            raw_next = true;
                        }
                    }
                }
                Chunk::Entity(value) => {
                    raw_next = false;
                    if !built.bytes.is_empty() {
                        self.append_text(&built.take(), range.clone())?;
                    }
                    self.guard.enter()?;
                    let outer_tag = self.tag.take();
                    content(&mut Cursor::over(self.text, value), self)?;
                    self.tag = outer_tag;
                    built.bytes.clear();
                    self.guard.leave();
                }
            }
        }
        if !built.bytes.is_empty() {
            self.append_text(&built.take(), range)?;
        }
        Ok(())
    }

    /// Add a CDATA section's text, each `\r\n` and lone `\r` made `\n`.
    pub(super) fn expand_cdata(&mut self, text: &'t str, range: Range<usize>) -> Step<()> {
        if !text.contains('\r') {
            return self.append_text(text, range);
        }
        let (mut built, mut rest) = (String::new(), text);
        while let Some(at) = rest.find('\r') {
            built.push_str(&rest[..at]);
            built.push('\n');
            rest = if rest.as_bytes().get(at + 1) == Some(&b'\n') { &rest[at + 2..] } else { &rest[at + 1..] };
        }
        built.push_str(rest);
        self.append_text(&built, range)
    }

    /// Give an attribute's value with its references expanded and its white space normalized.
    pub(super) fn attribute_value(&mut self, range: Range<usize>) -> Step<String> {
        let raw = &self.text[range.clone()];
        if !raw.bytes().any(|byte| matches!(byte, b'&' | b'\t' | b'\n' | b'\r')) {
            return Ok(raw.to_string());
        }
        let mut built = Built::default();
        self.expand_attribute(range, &mut built)?;
        Ok(built.take())
    }

    fn expand_attribute(&mut self, range: Range<usize>, built: &mut Built) -> Step<()> {
        let mut cursor = Cursor::over(self.text, range);
        while !cursor.at_end() {
            let byte = cursor.byte()?;
            if byte != b'&' {
                cursor.advance(1);
                built.push_attribute_byte(byte, cursor.byte().ok());
                continue;
            }
            let start = cursor.pos();
            match cursor.reference() {
                Some(Reference::Char(ch)) => {
                    for &byte in ch.encode_utf8(&mut [0; 4]).as_bytes() {
                        if self.guard.depth == 0 {
                            built.bytes.push(byte);
                        } else if byte == b'<' {
                            return malformed("'<' in an attribute value");
                        } else {
                            built.push_attribute_byte(byte, None);
                        }
                    }
                }
                Some(Reference::Entity(name)) => {
                    let Some((_, value)) = self.entities.iter().find(|(declared, _)| *declared == name).cloned() else {
                        return Err(XmlError::UnknownEntity { name: name.to_string(), offset: start });
                    };
                    self.guard.enter()?;
                    self.expand_attribute(value, built)?;
                    self.guard.leave();
                }
                None => return malformed("a reference that is not well-formed"),
            }
        }
        Ok(())
    }
}
