//! Scans anchors, aliases and tags.

use super::super::error::{Mark, quoted};
use super::super::reader::{is_blank_or_end, is_space_or_end, is_word};
use super::super::tokens::{Token, TokenKind};
use super::{Scanned, Scanner};

impl Scanner {
    pub(super) fn scan_anchor(&mut self, alias: bool) -> Scanned<Token> {
        let start = self.reader.mark();
        let context = if alias { "while scanning an alias" } else { "while scanning an anchor" };
        self.reader.forward(1);
        let mut length = 0;
        while is_word(self.reader.peek(length)) {
            length += 1;
        }
        if length == 0 {
            let problem = format!("expected alphabetic or numeric character, but found {}", quoted(self.reader.peek(0)));
            return Err(self.error(Some(context), Some(start), &problem, self.reader.mark()));
        }
        let name = self.reader.prefix(length);
        self.reader.forward(length);
        let ch = self.reader.peek(0);
        if !(is_blank_or_end(ch) || "?:,]}%@`".contains(ch)) {
            let problem = format!("expected alphabetic or numeric character, but found {}", quoted(ch));
            return Err(self.error(Some(context), Some(start), &problem, self.reader.mark()));
        }
        let kind = if alias { TokenKind::Alias(name) } else { TokenKind::Anchor(name) };
        Ok(Token::new(kind, start, self.reader.mark()))
    }

    pub(super) fn scan_tag(&mut self) -> Scanned<Token> {
        let start = self.reader.mark();
        let ch = self.reader.peek(1);
        let (handle, suffix) = if ch == '<' {
            self.reader.forward(2);
            let suffix = self.scan_tag_uri("tag", start)?;
            if self.reader.peek(0) != '>' {
                let problem = format!("expected '>', but found {}", quoted(self.reader.peek(0)));
                return Err(self.error(Some("while parsing a tag"), Some(start), &problem, self.reader.mark()));
            }
            self.reader.forward(1);
            (None, suffix)
        } else if is_blank_or_end(ch) {
            self.reader.forward(1);
            (None, "!".to_string())
        } else {
            let mut length = 1;
            let mut use_handle = false;
            let mut ch = ch;
            while !is_space_or_end(ch) {
                if ch == '!' {
                    use_handle = true;
                    break;
                }
                length += 1;
                ch = self.reader.peek(length);
            }
            let handle = if use_handle {
                self.scan_tag_handle("tag", start)?
            } else {
                self.reader.forward(1);
                "!".to_string()
            };
            (Some(handle), self.scan_tag_uri("tag", start)?)
        };
        let ch = self.reader.peek(0);
        if !is_space_or_end(ch) {
            let problem = format!("expected ' ', but found {}", quoted(ch));
            return Err(self.error(Some("while scanning a tag"), Some(start), &problem, self.reader.mark()));
        }
        Ok(Token::new(TokenKind::Tag { handle, suffix }, start, self.reader.mark()))
    }

    pub(super) fn scan_tag_handle(&mut self, name: &str, start: Mark) -> Scanned<String> {
        let context = format!("while scanning a {name}");
        let ch = self.reader.peek(0);
        if ch != '!' {
            return Err(self.error(Some(&context), Some(start), &format!("expected '!', but found {}", quoted(ch)), self.reader.mark()));
        }
        let mut length = 1;
        let mut ch = self.reader.peek(length);
        if ch != ' ' {
            while is_word(ch) {
                length += 1;
                ch = self.reader.peek(length);
            }
            if ch != '!' {
                self.reader.forward(length);
                return Err(self.error(Some(&context), Some(start), &format!("expected '!', but found {}", quoted(ch)), self.reader.mark()));
            }
            length += 1;
        }
        let handle = self.reader.prefix(length);
        self.reader.forward(length);
        Ok(handle)
    }

    pub(super) fn scan_tag_uri(&mut self, name: &str, start: Mark) -> Scanned<String> {
        let mut chunks = String::new();
        let mut length = 0;
        let mut ch = self.reader.peek(length);
        while ch.is_ascii_alphanumeric() || "-;/?:@&=+$,_.!~*'()[]%".contains(ch) {
            if ch == '%' {
                chunks.push_str(&self.reader.prefix(length));
                self.reader.forward(length);
                length = 0;
                chunks.push_str(&self.scan_uri_escapes(name, start)?);
            } else {
                length += 1;
            }
            ch = self.reader.peek(length);
        }
        if length != 0 {
            chunks.push_str(&self.reader.prefix(length));
            self.reader.forward(length);
        }
        if chunks.is_empty() {
            let problem = format!("expected URI, but found {}", quoted(ch));
            return Err(self.error(Some(&format!("while parsing a {name}")), Some(start), &problem, self.reader.mark()));
        }
        Ok(chunks)
    }

    fn scan_uri_escapes(&mut self, name: &str, start: Mark) -> Scanned<String> {
        let context = format!("while scanning a {name}");
        let mut bytes = Vec::new();
        let mark = self.reader.mark();
        while self.reader.peek(0) == '%' {
            self.reader.forward(1);
            for ahead in 0..2 {
                let ch = self.reader.peek(ahead);
                if !ch.is_ascii_hexdigit() {
                    let problem = format!("expected URI escape sequence of 2 hexadecimal numbers, but found {}", quoted(ch));
                    return Err(self.error(Some(&context), Some(start), &problem, self.reader.mark()));
                }
            }
            bytes.push(u8::from_str_radix(&self.reader.prefix(2), 16).unwrap_or(0));
            self.reader.forward(2);
        }
        String::from_utf8(bytes).map_err(|error| self.error(Some(&context), Some(start), &utf8_error_text(error.as_bytes()), mark))
    }
}

/// Write why bytes are not UTF-8. Takes the bytes. Returns the text.
fn utf8_error_text(bytes: &[u8]) -> String {
    saw_model::python_text::utf8::decode_error_text(bytes).unwrap_or_default()
}
