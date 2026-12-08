//! Rewrites the escapes outside a bracket expression.

use crate::patterns::PatternError;

use super::Rewriter;
use super::classes::class_escape;

impl Rewriter<'_> {
    /// Rewrite an escape outside a bracket expression. Returns the rewritten escape and, when it
    /// stands for one character, that character.
    pub(super) fn escape_outside_class(&mut self) -> Result<(String, Option<char>), PatternError> {
        let Some(&escaped) = self.chars.get(self.at + 1) else { return Err(self.invalid("a trailing backslash")) };
        if let Some(class) = class_escape(escaped) {
            self.at += 2;
            return Ok((class.bracketed(), None));
        }
        let anchor = match escaped {
            'b' => Some(r"\b"),
            'B' => Some(r"\B"),
            'A' => Some(r"\A"),
            'Z' => Some(r"\z"),
            _ => None,
        };
        if let Some(anchor) = anchor {
            self.at += 2;
            return Ok((anchor.to_string(), None));
        }
        let ch = self.escaped_character()?;
        Ok((self.character(ch), Some(ch)))
    }

    /// Read an escape that stands for one character, the backslash included. Returns the character.
    pub(super) fn escaped_character(&mut self) -> Result<char, PatternError> {
        let escaped = self.chars[self.at + 1];
        self.at += 2;
        let hex = |rewriter: &mut Self, digits: usize| -> Result<char, PatternError> {
            let text: String = rewriter.chars.iter().skip(rewriter.at).take(digits).collect();
            if text.chars().count() != digits || !text.chars().all(|ch| ch.is_ascii_hexdigit()) {
                return Err(rewriter.invalid("an incomplete hexadecimal escape"));
            }
            rewriter.at += digits;
            u32::from_str_radix(&text, 16).ok().and_then(char::from_u32).ok_or_else(|| rewriter.invalid("an escape outside Unicode"))
        };
        match escaped {
            'n' => Ok('\n'),
            't' => Ok('\t'),
            'r' => Ok('\r'),
            'f' => Ok('\x0c'),
            'v' => Ok('\x0b'),
            'a' => Ok('\x07'),
            'x' => hex(self, 2),
            'u' => hex(self, 4),
            'U' => hex(self, 8),
            '0' => {
                let mut value = 0u32;
                for _ in 0..2 {
                    match self.peek() {
                        Some(digit @ '0'..='7') => {
                            value = value * 8 + digit.to_digit(8).unwrap_or(0);
                            self.at += 1;
                        }
                        _ => break,
                    }
                }
                char::from_u32(value).ok_or_else(|| self.invalid("an octal escape"))
            }
            '1'..='9' => {
                let next: Vec<char> = self.chars.iter().skip(self.at).take(2).copied().collect();
                if escaped <= '7' && next.len() == 2 && next.iter().all(|ch| ('0'..='7').contains(ch)) {
                    self.at += 2;
                    let text: String = std::iter::once(escaped).chain(next).collect();
                    return u32::from_str_radix(&text, 8).ok().and_then(char::from_u32).ok_or_else(|| self.invalid("an octal escape"));
                }
                Err(self.unsupported("a back-reference"))
            }
            'N' => Err(self.unsupported("a named character escape")),
            ch if ch.is_ascii_alphanumeric() => Err(self.invalid("a bad escape")),
            ch => Ok(ch),
        }
    }
}
