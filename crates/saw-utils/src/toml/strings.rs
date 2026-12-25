//! Reads TOML strings: basic and literal, on one line or many, with tomllib's escapes.

use super::reader::{Parsed, Reader, SPACES, SPACES_AND_NEWLINES, illegal_in_line, illegal_in_lines};

/// The one-character escapes of a basic string and what each stands for.
const ESCAPES: [(char, char); 7] = [('b', '\u{8}'), ('t', '\t'), ('n', '\n'), ('f', '\u{c}'), ('r', '\r'), ('"', '"'), ('\\', '\\')];

/// Tell whether a number is a Unicode scalar value. Takes it. Returns the answer.
fn is_scalar_value(number: u32) -> bool {
    number <= 0xD7FF || (0xE000..=0x10FFFF).contains(&number)
}

impl Reader<'_> {
    /// Read a one-line basic string. Takes the position of its quote. Returns the position after
    /// it and its text.
    pub fn one_line_basic_string(&self, position: usize) -> Parsed<(usize, String)> {
        let _frame = self.enter()?;
        self.basic_string(position + 1, false)
    }

    /// Read a one-line literal string. Takes the position of its apostrophe. Returns the position
    /// after it and its text.
    pub fn literal_string(&self, position: usize) -> Parsed<(usize, String)> {
        let _frame = self.enter()?;
        let start = position + 1;
        let end = self.skip_until(start, "'", illegal_in_line, true)?;
        Ok((end + 1, self.source[start..end].to_string()))
    }

    /// Read a multi-line string, its first line end dropped and up to two quotes before its end
    /// kept. Takes the position of its first quote and whether it is literal. Returns the position
    /// after it and its text.
    pub fn multiline_string(&self, position: usize, literal: bool) -> Parsed<(usize, String)> {
        let _frame = self.enter()?;
        let mut position = position + 3;
        if self.continues_with(position, "\n") {
            position += 1;
        }
        let (delimiter, mut text) = if literal {
            let end = self.skip_until(position, "'''", illegal_in_lines, true)?;
            let text = self.source[position..end].to_string();
            position = end + 3;
            ("'", text)
        } else {
            let (after, text) = self.basic_string(position, true)?;
            position = after;
            ("\"", text)
        };
        for _ in 0..2 {
            if !self.continues_with(position, delimiter) {
                break;
            }
            position += 1;
            text.push_str(delimiter);
        }
        Ok((position, text))
    }

    /// Read the body of a basic string up to its closing quotes. Takes the position after the
    /// opening quotes and whether it spans lines. Returns the position after it and its text.
    fn basic_string(&self, position: usize, multiline: bool) -> Parsed<(usize, String)> {
        let _frame = self.enter()?;
        let refused = if multiline { illegal_in_lines } else { illegal_in_line };
        let mut text = String::new();
        let (mut start, mut position) = (position, position);
        loop {
            let Some(ch) = self.at(position) else { return self.refused("Unterminated string", position) };
            if ch == '"' {
                if !multiline {
                    text.push_str(&self.source[start..position]);
                    return Ok((position + 1, text));
                }
                if self.continues_with(position, "\"\"\"") {
                    text.push_str(&self.source[start..position]);
                    return Ok((position + 3, text));
                }
                position += 1;
                continue;
            }
            if ch == '\\' {
                text.push_str(&self.source[start..position]);
                let (after, escaped) = if multiline { self.multiline_escape(position)? } else { self.escape(position, false)? };
                text.push_str(&escaped);
                (start, position) = (after, after);
                continue;
            }
            if refused(ch) {
                return self.refused(&format!("Illegal character {}", crate::text_forms::quoted_text(&ch.to_string())), position);
            }
            position += ch.len_utf8();
        }
    }

    /// Read one escape of a multi-line basic string, as tomllib's `parse_basic_str_escape_multiline`
    /// does. Takes the position of its backslash. Returns the position after it and the text it
    /// stands for.
    fn multiline_escape(&self, position: usize) -> Parsed<(usize, String)> {
        let _frame = self.enter()?;
        self.escape(position, true)
    }

    /// Read one escape of a basic string. Takes the position of its backslash and whether the
    /// string spans lines. Returns the position after it and the text it stands for.
    fn escape(&self, position: usize, multiline: bool) -> Parsed<(usize, String)> {
        let _frame = self.enter()?;
        let second = self.at(position + 1);
        let after = position + 1 + second.map_or(1, char::len_utf8);
        if multiline && matches!(second, Some(' ' | '\t' | '\n')) {
            let mut position = after;
            if second != Some('\n') {
                position = self.skip(position, SPACES)?;
                match self.at(position) {
                    None => return Ok((position, String::new())),
                    Some('\n') => position += 1,
                    Some(_) => return self.refused("Unescaped '\\' in a string", position),
                }
            }
            return Ok((self.skip(position, SPACES_AND_NEWLINES)?, String::new()));
        }
        match second {
            Some('u') => self.hex_character(after, 4),
            Some('U') => self.hex_character(after, 8),
            Some(letter) => match ESCAPES.iter().find(|(escape, _)| *escape == letter) {
                Some((_, meaning)) => Ok((after, meaning.to_string())),
                None => self.refused("Unescaped '\\' in a string", after),
            },
            None => self.refused("Unescaped '\\' in a string", after),
        }
    }

    /// Read the hex digits of a `\u` or `\U` escape. Takes the position of the digits and their
    /// count. Returns the position after them and the character they name.
    fn hex_character(&self, position: usize, count: usize) -> Parsed<(usize, String)> {
        let _frame = self.enter()?;
        let digits = self.source.get(position..position + count).filter(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let Some(digits) = digits else { return self.refused("Invalid hex value", position) };
        let position = position + count;
        let number = u32::from_str_radix(digits, 16).unwrap_or(u32::MAX);
        self.call_leaf()?;
        match char::from_u32(number).filter(|_| is_scalar_value(number)) {
            Some(ch) => Ok((position, ch.to_string())),
            None => self.refused("Escaped character is not a Unicode scalar value", position),
        }
    }
}
