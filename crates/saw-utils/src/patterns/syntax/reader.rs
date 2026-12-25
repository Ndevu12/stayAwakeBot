//! Reads a pattern one token at a time, an escape and the character after it being one token.

use crate::patterns::PatternError;

/// One token of a pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Token {
    Char(char),
    Escape(char),
}

/// A pattern being read.
pub(super) struct Reader {
    chars: Vec<char>,
    at: usize,
}

impl Reader {
    /// Start reading a pattern. Takes the pattern. Returns the reader, or why the pattern ends in a
    /// lone backslash.
    pub(super) fn new(source: &str) -> Result<Reader, PatternError> {
        let chars: Vec<char> = source.chars().collect();
        let mut index = 0;
        while index < chars.len() {
            if chars[index] == '\\' {
                if index + 1 == chars.len() {
                    return Err(PatternError::Invalid("bad escape (end of pattern)".to_string()));
                }
                index += 1;
            }
            index += 1;
        }
        Ok(Reader { chars, at: 0 })
    }

    /// Look at the next token. Returns it, or None at the end.
    pub(super) fn peek(&self) -> Option<Token> {
        match self.chars.get(self.at)? {
            '\\' => self.chars.get(self.at + 1).map(|ch| Token::Escape(*ch)),
            ch => Some(Token::Char(*ch)),
        }
    }

    /// Take the next token. Returns it, or None at the end.
    pub(super) fn next(&mut self) -> Option<Token> {
        let token = self.peek()?;
        self.at += if matches!(token, Token::Escape(_)) { 2 } else { 1 };
        Some(token)
    }

    /// Take the next token when it is a given character. Takes the character. Returns whether it was
    /// taken.
    pub(super) fn eat(&mut self, ch: char) -> bool {
        let taken = self.peek() == Some(Token::Char(ch));
        if taken {
            self.at += 1;
        }
        taken
    }

    /// Tell whether the next token is a plain character among some. Takes the characters. Returns
    /// the answer.
    pub(super) fn next_is(&self, among: &str) -> bool {
        matches!(self.peek(), Some(Token::Char(ch)) if among.contains(ch))
    }

    /// Take up to a number of plain characters that pass a test. Takes the most to take and the
    /// test. Returns the characters taken.
    pub(super) fn take_while(&mut self, most: usize, test: impl Fn(char) -> bool) -> String {
        let mut taken = String::new();
        while taken.chars().count() < most {
            match self.peek() {
                Some(Token::Char(ch)) if test(ch) => {
                    taken.push(ch);
                    self.at += 1;
                }
                _ => break,
            }
        }
        taken
    }

    /// Take characters up to a terminator, which is taken too. Takes the terminator. Returns the
    /// characters before it, or why the name is missing or unterminated.
    pub(super) fn take_name(&mut self, terminator: char) -> Result<String, PatternError> {
        let mut name = String::new();
        loop {
            match self.next() {
                None => return Err(PatternError::Invalid(format!("missing {terminator}, unterminated name"))),
                Some(Token::Char(ch)) if ch == terminator => break,
                Some(Token::Char(ch)) => name.push(ch),
                Some(Token::Escape(ch)) => {
                    name.push('\\');
                    name.push(ch);
                }
            }
        }
        if name.is_empty() {
            return Err(PatternError::Invalid("missing group name".to_string()));
        }
        Ok(name)
    }

    /// Return where the reader stands. Returns the character position.
    pub(super) fn position(&self) -> usize {
        self.at
    }

    /// Go back to a position. Takes the position.
    pub(super) fn seek(&mut self, at: usize) {
        self.at = at;
    }
}
