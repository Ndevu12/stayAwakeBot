//! Scans directives: the YAML version, tag handles, and those saw does not read.

use saw_model::python_text::numbers::int_from_text;

use saw_model::data_value::python_text_repr;

use super::super::error::{Mark, YamlError, quoted};
use super::super::reader::{is_break_or_end, is_space_or_end, is_word};
use super::super::tokens::{DirectiveValue, Token, TokenKind};
use super::{Scanned, Scanner};
use saw_model::python_text::exception::PythonException;

impl Scanner {
    pub(super) fn scan_directive(&mut self) -> Scanned<Token> {
        let start = self.reader.mark();
        self.reader.forward(1);
        let name = self.scan_directive_name(start)?;
        let (value, end) = match name.as_str() {
            "YAML" => {
                let value = self.scan_yaml_directive_value(start)?;
                (value, self.reader.mark())
            }
            "TAG" => {
                let value = self.scan_tag_directive_value(start)?;
                (value, self.reader.mark())
            }
            _ => {
                let end = self.reader.mark();
                while !is_break_or_end(self.reader.peek(0)) {
                    self.reader.forward(1);
                }
                (DirectiveValue::Other, end)
            }
        };
        self.scan_directive_ignored_line(start)?;
        Ok(Token::new(TokenKind::Directive { name, value }, start, end))
    }

    fn directive_error(&self, start: Mark, problem: &str) -> YamlError {
        self.error(Some("while scanning a directive"), Some(start), problem, self.reader.mark())
    }

    fn scan_directive_name(&mut self, start: Mark) -> Scanned<String> {
        let mut length = 0;
        while is_word(self.reader.peek(length)) {
            length += 1;
        }
        let ch = self.reader.peek(length);
        if length == 0 {
            return Err(self.directive_error(start, &format!("expected alphabetic or numeric character, but found {}", quoted(ch))));
        }
        let name = self.reader.prefix(length);
        self.reader.forward(length);
        let ch = self.reader.peek(0);
        if !is_space_or_end(ch) {
            return Err(self.directive_error(start, &format!("expected alphabetic or numeric character, but found {}", quoted(ch))));
        }
        Ok(name)
    }

    fn scan_yaml_directive_value(&mut self, start: Mark) -> Scanned<DirectiveValue> {
        while self.reader.peek(0) == ' ' {
            self.reader.forward(1);
        }
        let major_is_one = self.scan_yaml_directive_number(start)?;
        if self.reader.peek(0) != '.' {
            return Err(self.directive_error(start, &format!("expected a digit or '.', but found {}", quoted(self.reader.peek(0)))));
        }
        self.reader.forward(1);
        self.scan_yaml_directive_number(start)?;
        if !is_space_or_end(self.reader.peek(0)) {
            return Err(self.directive_error(start, &format!("expected a digit or ' ', but found {}", quoted(self.reader.peek(0)))));
        }
        Ok(DirectiveValue::Version { major_is_one })
    }

    /// Scan a version number. Takes the directive's mark. Returns whether the number is one.
    fn scan_yaml_directive_number(&mut self, start: Mark) -> Scanned<bool> {
        if !self.reader.peek(0).is_ascii_digit() {
            return Err(self.directive_error(start, &format!("expected a digit, but found {}", quoted(self.reader.peek(0)))));
        }
        let mut length = 0;
        while self.reader.peek(length).is_ascii_digit() {
            length += 1;
        }
        let digits = self.reader.prefix(length);
        let number = int_from_text(&digits, 10).map_err(|error| YamlError::python(PythonException::ValueError, error.python_text(&digits, python_text_repr)))?;
        self.reader.forward(length);
        Ok(number.to_i64() == Some(1))
    }

    fn scan_tag_directive_value(&mut self, start: Mark) -> Scanned<DirectiveValue> {
        while self.reader.peek(0) == ' ' {
            self.reader.forward(1);
        }
        let handle = self.scan_tag_handle("directive", start)?;
        if self.reader.peek(0) != ' ' {
            return Err(self.directive_error(start, &format!("expected ' ', but found {}", quoted(self.reader.peek(0)))));
        }
        while self.reader.peek(0) == ' ' {
            self.reader.forward(1);
        }
        let prefix = self.scan_tag_uri("directive", start)?;
        if !is_space_or_end(self.reader.peek(0)) {
            return Err(self.directive_error(start, &format!("expected ' ', but found {}", quoted(self.reader.peek(0)))));
        }
        Ok(DirectiveValue::Tag { handle, prefix })
    }

    fn scan_directive_ignored_line(&mut self, start: Mark) -> Scanned<()> {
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
            return Err(self.directive_error(start, &format!("expected a comment or a line break, but found {}", quoted(ch))));
        }
        self.scan_line_break();
        Ok(())
    }

}
