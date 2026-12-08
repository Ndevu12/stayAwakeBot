//! Rewrites a look-behind that opens the pattern and a look-ahead that closes it into text they
//! consume.

use crate::patterns::PatternError;

use super::Rewriter;
use super::classes::{CharClass, class_escape};

/// One element of a pattern and how often it repeats.
enum Item {
    Class(CharClass, Option<char>),
    Literal(char, Option<char>),
    Other,
}

impl Rewriter<'_> {
    /// Rewrite a look-ahead that closes the pattern into text that consumes what it checks. Returns
    /// that text.
    pub(super) fn trailing_lookahead(&mut self) -> Result<String, PatternError> {
        let negative = self.chars[self.at + 2] == '!';
        self.at += 3;
        let inner_start = self.at;
        let mut depth = 0usize;
        let mut end = None;
        let mut index = self.at;
        while index < self.chars.len() {
            match self.chars[index] {
                '\\' => index += 1,
                '[' => {
                    index += 1;
                    if self.chars.get(index) == Some(&'^') {
                        index += 1;
                    }
                    if self.chars.get(index) == Some(&']') {
                        index += 1;
                    }
                    while index < self.chars.len() && self.chars[index] != ']' {
                        if self.chars[index] == '\\' {
                            index += 1;
                        }
                        index += 1;
                    }
                }
                '(' => depth += 1,
                ')' if depth == 0 => {
                    end = Some(index);
                    break;
                }
                ')' => depth -= 1,
                _ => {}
            }
            index += 1;
        }
        let Some(end) = end else { return Err(self.invalid("an unterminated look-ahead")) };
        if end + 1 != self.chars.len() {
            return Err(self.unsupported("a look-ahead inside the pattern"));
        }
        if !negative {
            let mut consumed = String::new();
            while self.at < end {
                consumed.push_str(&self.element()?);
            }
            self.at = end + 1;
            return Ok(consumed);
        }
        let mut items = Vec::new();
        while self.at < end {
            items.push(self.item()?);
        }
        self.at = end + 1;
        let not_followed = match items.as_slice() {
            [Item::Class(class, None)] => format!(r"(?:{}|\z)", class.complement()),
            [Item::Literal(ch, None)] => format!(r"(?:[^{}]|\z)", self.character(*ch)),
            [Item::Class(run, Some('*')), rest @ ..] if !rest.is_empty() => {
                let mut word = Vec::new();
                for item in rest {
                    match item {
                        Item::Literal(ch, None) => word.push(*ch),
                        _ => return Err(self.unsupported_lookahead(inner_start, end)),
                    }
                }
                if crate::patterns::class_holds(&run.bracketed(), word[0], self.ignore_case())? {
                    return Err(self.unsupported_lookahead(inner_start, end));
                }
                let mut ways = vec![format!(r"[^{}{}]", run.bracketed(), self.character(word[0])), r"\z".to_string()];
                for taken in 1..word.len() {
                    let lead: String = word[..taken].iter().map(|ch| self.character(*ch)).collect();
                    ways.push(format!(r"{lead}(?:[^{}]|\z)", self.character(word[taken])));
                }
                format!("{}*(?:{})", run.bracketed(), ways.join("|"))
            }
            _ => return Err(self.unsupported_lookahead(inner_start, end)),
        };
        Ok(not_followed)
    }

    fn unsupported_lookahead(&self, start: usize, end: usize) -> PatternError {
        let inner: String = self.chars[start..end].iter().collect();
        self.unsupported(&format!("the negative look-ahead {inner:?}"))
    }

    /// Read one element with its repetition, keeping what a look-ahead needs. Returns the item.
    fn item(&mut self) -> Result<Item, PatternError> {
        if self.peek() == Some('|') {
            self.at += 1;
            return Ok(Item::Other);
        }
        let start = self.at;
        let class = match self.peek() {
            Some('[') => Some(self.bracket_class()?),
            Some('\\') if self.chars.get(self.at + 1).is_some_and(|ch| "dDwWsS".contains(*ch)) => Some(self.single_character()?),
            _ => None,
        };
        let literal_char = match (class.is_some(), self.peek()) {
            (false, Some('\\')) => {
                let escaped = self.escape_outside_class()?;
                escaped.1
            }
            (false, Some(ch)) if !"()|.^$*+?{".contains(ch) => {
                self.at += 1;
                Some(ch)
            }
            _ => None,
        };
        let repetition = match self.peek() {
            Some(ch @ ('*' | '+' | '?')) => {
                self.at += 1;
                if matches!(self.peek(), Some('?' | '+')) {
                    return Ok(Item::Other);
                }
                Some(ch)
            }
            Some('{') => return Ok(Item::Other),
            _ => None,
        };
        Ok(match (class, literal_char) {
            (Some(class), _) => Item::Class(class, repetition),
            (None, Some(ch)) => Item::Literal(ch, repetition),
            (None, None) => {
                if self.at == start {
                    self.element()?;
                }
                Item::Other
            }
        })
    }

    /// Read a single-character element: a literal, a class escape or a bracket expression. Returns
    /// the class.
    pub(super) fn single_character(&mut self) -> Result<CharClass, PatternError> {
        match self.peek() {
            Some('[') => self.bracket_class(),
            Some('\\') => {
                let escape = self.chars.get(self.at + 1).copied();
                if let Some(class) = escape.and_then(class_escape) {
                    self.at += 2;
                    return Ok(class);
                }
                match self.escape_outside_class()? {
                    (_, Some(ch)) => Ok(CharClass { body: self.character(ch), negated: false }),
                    _ => Err(self.unsupported("a look-around over a non-character escape")),
                }
            }
            Some(ch) if !"()|.^$*+?{".contains(ch) => {
                self.at += 1;
                Ok(CharClass { body: self.character(ch), negated: false })
            }
            _ => Err(self.unsupported("a look-around over more than one character")),
        }
    }
}
