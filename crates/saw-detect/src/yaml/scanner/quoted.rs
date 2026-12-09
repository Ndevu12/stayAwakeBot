//! Scans single- and double-quoted scalars, with every escape main's scanner reads.

use super::super::error::{Mark, YamlError, quoted};
use super::super::reader::{is_blank_or_end, is_break};
use saw_model::python_text::surrogate_text::SurrogateTextBuilder;
use super::super::tokens::{Token, TokenKind};
use super::{Scanned, Scanner};
use saw_model::python_text::exception::PythonException;

const DOUBLE_QUOTED: &str = "while scanning a double-quoted scalar";
const QUOTED: &str = "while scanning a quoted scalar";

/// Return the character a one-character escape stands for. Takes the character after the
/// backslash. Returns the character, or None for a character that is no such escape.
fn escape_replacement(ch: char) -> Option<char> {
    Some(match ch {
        '0' => '\0',
        'a' => '\x07',
        'b' => '\x08',
        't' | '\t' => '\t',
        'n' => '\n',
        'v' => '\x0b',
        'f' => '\x0c',
        'r' => '\r',
        'e' => '\x1b',
        ' ' => ' ',
        '"' => '"',
        '\\' => '\\',
        '/' => '/',
        'N' => '\u{85}',
        '_' => '\u{a0}',
        'L' => '\u{2028}',
        'P' => '\u{2029}',
        _ => return None,
    })
}

impl Scanner {
    pub(super) fn scan_flow_scalar(&mut self, double: bool) -> Scanned<Token> {
        let mut chunks = SurrogateTextBuilder::default();
        let start = self.reader.mark();
        let quote = self.reader.peek(0);
        self.reader.forward(1);
        self.scan_flow_scalar_non_spaces(double, start, &mut chunks)?;
        while self.reader.peek(0) != quote {
            self.scan_flow_scalar_spaces(start, &mut chunks)?;
            self.scan_flow_scalar_non_spaces(double, start, &mut chunks)?;
        }
        self.reader.forward(1);
        let style = Some(if double { '"' } else { '\'' });
        Ok(Token::new(TokenKind::Scalar { value: chunks.finish(), plain: false, style }, start, self.reader.mark()))
    }

    fn scan_flow_scalar_non_spaces(&mut self, double: bool, start: Mark, chunks: &mut SurrogateTextBuilder) -> Scanned<()> {
        loop {
            let mut length = 0;
            while !("'\"\\".contains(self.reader.peek(length)) || is_blank_or_end(self.reader.peek(length))) {
                length += 1;
            }
            if length != 0 {
                chunks.push_str(&self.reader.prefix(length));
                self.reader.forward(length);
            }
            let ch = self.reader.peek(0);
            if !double && ch == '\'' && self.reader.peek(1) == '\'' {
                chunks.push_str("'");
                self.reader.forward(2);
            } else if (double && ch == '\'') || (!double && (ch == '"' || ch == '\\')) {
                chunks.push_str(&ch.to_string());
                self.reader.forward(1);
            } else if double && ch == '\\' {
                self.reader.forward(1);
                self.scan_escape(start, chunks)?;
            } else {
                return Ok(());
            }
        }
    }

    /// Read the escape after a backslash. Takes the scalar's mark and the text read before it.
    fn scan_escape(&mut self, start: Mark, chunks: &mut SurrogateTextBuilder) -> Scanned<()> {
        let ch = self.reader.peek(0);
        let digits = match ch {
            'x' => 2,
            'u' => 4,
            'U' => 8,
            _ => 0,
        };
        if let Some(replacement) = escape_replacement(ch) {
            chunks.push_str(&replacement.to_string());
            self.reader.forward(1);
        } else if digits != 0 {
            self.reader.forward(1);
            for ahead in 0..digits {
                let found = self.reader.peek(ahead);
                if !found.is_ascii_hexdigit() {
                    let problem = format!("expected escape sequence of {digits} hexadecimal numbers, but found {}", quoted(found));
                    return Err(self.error(Some(DOUBLE_QUOTED), Some(start), &problem, self.reader.mark()));
                }
            }
            let code = u32::from_str_radix(&self.reader.prefix(digits), 16).unwrap_or(u32::MAX);
            if code > 0x10FFFF {
                return Err(YamlError::python(PythonException::ValueError, "chr() arg not in range(0x110000)".to_string()));
            }
            chunks.push_code_point(code);
            self.reader.forward(digits);
        } else if is_break(ch) {
            self.scan_line_break();
            let breaks = self.scan_flow_scalar_breaks(start)?;
            chunks.push_str(&breaks);
        } else {
            let problem = format!("found unknown escape character {}", quoted(ch));
            return Err(self.error(Some(DOUBLE_QUOTED), Some(start), &problem, self.reader.mark()));
        }
        Ok(())
    }

    fn scan_flow_scalar_spaces(&mut self, start: Mark, chunks: &mut SurrogateTextBuilder) -> Scanned<()> {
        let mut length = 0;
        while matches!(self.reader.peek(length), ' ' | '\t') {
            length += 1;
        }
        let whitespaces = self.reader.prefix(length);
        self.reader.forward(length);
        let ch = self.reader.peek(0);
        if ch == '\0' {
            return Err(self.error(Some(QUOTED), Some(start), "found unexpected end of stream", self.reader.mark()));
        }
        if is_break(ch) {
            let line_break = self.scan_line_break();
            let breaks = self.scan_flow_scalar_breaks(start)?;
            if line_break != "\n" {
                chunks.push_str(&line_break);
            } else if breaks.is_empty() {
                chunks.push_str(" ");
            }
            chunks.push_str(&breaks);
        } else {
            chunks.push_str(&whitespaces);
        }
        Ok(())
    }

    /// Take the line breaks inside a quoted scalar. Takes the scalar's mark. Returns the breaks.
    fn scan_flow_scalar_breaks(&mut self, start: Mark) -> Scanned<String> {
        let mut chunks = String::new();
        loop {
            if (self.reader.starts_with("---") || self.reader.starts_with("...")) && is_blank_or_end(self.reader.peek(3)) {
                return Err(self.error(Some(QUOTED), Some(start), "found unexpected document separator", self.reader.mark()));
            }
            while matches!(self.reader.peek(0), ' ' | '\t') {
                self.reader.forward(1);
            }
            if !is_break(self.reader.peek(0)) {
                return Ok(chunks);
            }
            let line_break = self.scan_line_break();
            chunks.push_str(&line_break);
        }
    }
}
