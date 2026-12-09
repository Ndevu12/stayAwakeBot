//! Scans plain scalars, the unquoted ones whose type the resolver decides.

use super::super::reader::{is_blank_or_end, is_break};
use saw_model::python_text::surrogate_text::SurrogateText;
use super::super::tokens::{Token, TokenKind};
use super::Scanner;

impl Scanner {
    pub(super) fn scan_plain(&mut self) -> Token {
        let mut chunks = String::new();
        let start = self.reader.mark();
        let mut end = start;
        let indent = self.indent + 1;
        let mut spaces: Vec<String> = Vec::new();
        loop {
            let mut length = 0;
            if self.reader.peek(0) == '#' {
                break;
            }
            loop {
                let ch = self.reader.peek(length);
                let after = self.reader.peek(length + 1);
                let ends_at_colon = ch == ':' && (is_blank_or_end(after) || (self.flow_level != 0 && ",[]{}".contains(after)));
                if is_blank_or_end(ch) || ends_at_colon || (self.flow_level != 0 && ",?[]{}".contains(ch)) {
                    break;
                }
                length += 1;
            }
            if length == 0 {
                break;
            }
            self.allow_simple_key = false;
            chunks.push_str(&spaces.concat());
            chunks.push_str(&self.reader.prefix(length));
            self.reader.forward(length);
            end = self.reader.mark();
            spaces = self.scan_plain_spaces();
            if spaces.is_empty() || self.reader.peek(0) == '#' || (self.flow_level == 0 && (self.reader.column() as isize) < indent) {
                break;
            }
        }
        Token::new(TokenKind::Scalar { value: SurrogateText::Text(chunks), plain: true, style: None }, start, end)
    }

    /// Take the spaces and line breaks after a piece of a plain scalar. Returns what they fold
    /// into, empty when the scalar ends.
    fn scan_plain_spaces(&mut self) -> Vec<String> {
        let mut chunks = Vec::new();
        let mut length = 0;
        while self.reader.peek(length) == ' ' {
            length += 1;
        }
        let whitespaces = self.reader.prefix(length);
        self.reader.forward(length);
        if is_break(self.reader.peek(0)) {
            let line_break = self.scan_line_break();
            self.allow_simple_key = true;
            if self.at_document_separator() {
                return Vec::new();
            }
            let mut breaks = Vec::new();
            while self.reader.peek(0) == ' ' || is_break(self.reader.peek(0)) {
                if self.reader.peek(0) == ' ' {
                    self.reader.forward(1);
                } else {
                    breaks.push(self.scan_line_break());
                    if self.at_document_separator() {
                        return Vec::new();
                    }
                }
            }
            if line_break != "\n" {
                chunks.push(line_break);
            } else if breaks.is_empty() {
                chunks.push(" ".to_string());
            }
            chunks.extend(breaks);
        } else if !whitespaces.is_empty() {
            chunks.push(whitespaces);
        }
        chunks
    }

    fn at_document_separator(&self) -> bool {
        (self.reader.starts_with("---") || self.reader.starts_with("...")) && is_blank_or_end(self.reader.peek(3))
    }
}
