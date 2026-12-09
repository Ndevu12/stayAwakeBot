//! Scans literal and folded block scalars, with their chomping and indentation indicators.

use super::super::error::{Mark, quoted};
use super::super::reader::{is_break, is_break_or_end, is_space_or_end};
use saw_model::python_text::surrogate_text::SurrogateText;
use super::super::tokens::{Token, TokenKind};
use super::{Scanned, Scanner};

const BLOCK_SCALAR: &str = "while scanning a block scalar";

impl Scanner {
    pub(super) fn scan_block_scalar(&mut self, folded: bool) -> Scanned<Token> {
        let mut chunks = String::new();
        let start = self.reader.mark();
        self.reader.forward(1);
        let (chomping, increment) = self.scan_block_scalar_indicators(start)?;
        self.scan_block_scalar_ignored_line(start)?;
        let min_indent = (self.indent + 1).max(1) as usize;
        let (mut breaks, mut end, indent) = match increment {
            None => {
                let (breaks, max_indent, end) = self.scan_block_scalar_indentation();
                (breaks, end, min_indent.max(max_indent))
            }
            Some(increment) => {
                let indent = min_indent + increment - 1;
                let (breaks, end) = self.scan_block_scalar_breaks(indent);
                (breaks, end, indent)
            }
        };
        let mut line_break = String::new();
        while self.reader.column() == indent && self.reader.peek(0) != '\0' {
            chunks.push_str(&breaks.concat());
            let leading_non_space = !matches!(self.reader.peek(0), ' ' | '\t');
            let mut length = 0;
            while !is_break_or_end(self.reader.peek(length)) {
                length += 1;
            }
            chunks.push_str(&self.reader.prefix(length));
            self.reader.forward(length);
            line_break = self.scan_line_break();
            (breaks, end) = self.scan_block_scalar_breaks(indent);
            if self.reader.column() == indent && self.reader.peek(0) != '\0' {
                if folded && line_break == "\n" && leading_non_space && !matches!(self.reader.peek(0), ' ' | '\t') {
                    if breaks.is_empty() {
                        chunks.push(' ');
                    }
                } else {
                    chunks.push_str(&line_break);
                }
            } else {
                break;
            }
        }
        if chomping != Some(false) {
            chunks.push_str(&line_break);
        }
        if chomping == Some(true) {
            chunks.push_str(&breaks.concat());
        }
        let style = Some(if folded { '>' } else { '|' });
        Ok(Token::new(TokenKind::Scalar { value: SurrogateText::Text(chunks), plain: false, style }, start, end))
    }

    /// Read the chomping and indentation indicators. Takes the scalar's mark. Returns whether to
    /// keep (Some(true)) or strip (Some(false)) the final breaks, and the indentation increment.
    fn scan_block_scalar_indicators(&mut self, start: Mark) -> Scanned<(Option<bool>, Option<usize>)> {
        let (mut chomping, mut increment) = (None, None);
        let ch = self.reader.peek(0);
        if ch == '+' || ch == '-' {
            chomping = Some(ch == '+');
            self.reader.forward(1);
            if let Some(digit) = self.reader.peek(0).to_digit(10) {
                increment = Some(self.indentation_increment(start, digit)?);
            }
        } else if let Some(digit) = ch.to_digit(10) {
            increment = Some(self.indentation_increment(start, digit)?);
            let ch = self.reader.peek(0);
            if ch == '+' || ch == '-' {
                chomping = Some(ch == '+');
                self.reader.forward(1);
            }
        }
        let ch = self.reader.peek(0);
        if !is_space_or_end(ch) {
            let problem = format!("expected chomping or indentation indicators, but found {}", quoted(ch));
            return Err(self.error(Some(BLOCK_SCALAR), Some(start), &problem, self.reader.mark()));
        }
        Ok((chomping, increment))
    }

    fn indentation_increment(&mut self, start: Mark, digit: u32) -> Scanned<usize> {
        if digit == 0 {
            let problem = "expected indentation indicator in the range 1-9, but found 0";
            return Err(self.error(Some(BLOCK_SCALAR), Some(start), problem, self.reader.mark()));
        }
        self.reader.forward(1);
        Ok(digit as usize)
    }

    fn scan_block_scalar_ignored_line(&mut self, start: Mark) -> Scanned<()> {
        while self.reader.peek(0) == ' ' {
            self.reader.forward(1);
        }
        if self.reader.peek(0) == '#' {
            while !is_break_or_end(self.reader.peek(0)) {
                self.reader.forward(1);
            }
        }
        let ch = self.reader.peek(0);
        if !is_break_or_end(ch) {
            let problem = format!("expected a comment or a line break, but found {}", quoted(ch));
            return Err(self.error(Some(BLOCK_SCALAR), Some(start), &problem, self.reader.mark()));
        }
        self.scan_line_break();
        Ok(())
    }

    fn scan_block_scalar_indentation(&mut self) -> (Vec<String>, usize, Mark) {
        let (mut chunks, mut max_indent, mut end) = (Vec::new(), 0, self.reader.mark());
        while self.reader.peek(0) == ' ' || is_break(self.reader.peek(0)) {
            if self.reader.peek(0) != ' ' {
                chunks.push(self.scan_line_break());
                end = self.reader.mark();
            } else {
                self.reader.forward(1);
                max_indent = max_indent.max(self.reader.column());
            }
        }
        (chunks, max_indent, end)
    }

    fn scan_block_scalar_breaks(&mut self, indent: usize) -> (Vec<String>, Mark) {
        let (mut chunks, mut end) = (Vec::new(), self.reader.mark());
        while self.reader.column() < indent && self.reader.peek(0) == ' ' {
            self.reader.forward(1);
        }
        while is_break(self.reader.peek(0)) {
            chunks.push(self.scan_line_break());
            end = self.reader.mark();
            while self.reader.column() < indent && self.reader.peek(0) == ' ' {
                self.reader.forward(1);
            }
        }
        (chunks, end)
    }
}
