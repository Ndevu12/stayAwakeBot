//! Turns YAML text into tokens as main's YAML library's scanner does.

use std::collections::VecDeque;

use super::error::{Mark, YamlError};
use super::reader::Reader;
use super::tokens::{Token, TokenKind};

mod block;
mod directives;
mod dispatch;
mod fetch;
mod names;
mod plain;
mod quoted;

/// What scanning gives: the answer, or the error main's scanner raises.
pub type Scanned<T> = Result<T, YamlError>;

/// A place a mapping key may start, kept until a ':' settles it.
struct SimpleKey {
    token_number: usize,
    required: bool,
    index: usize,
    line: usize,
    column: usize,
    mark: Mark,
}

/// The scanner's state: the reader, the tokens waiting, the indentation and the simple keys.
pub struct Scanner {
    reader: Reader,
    done: bool,
    flow_level: usize,
    tokens: VecDeque<Token>,
    tokens_taken: usize,
    indent: isize,
    indents: Vec<isize>,
    allow_simple_key: bool,
    possible_simple_keys: Vec<(usize, SimpleKey)>,
}

impl Scanner {
    /// Start scanning a text. Takes its reader. Returns the scanner, holding the stream start.
    pub fn new(reader: Reader) -> Scanner {
        let mark = reader.mark();
        let tokens = VecDeque::from([Token::new(TokenKind::StreamStart, mark, mark)]);
        Scanner {
            reader,
            done: false,
            flow_level: 0,
            tokens,
            tokens_taken: 0,
            indent: -1,
            indents: Vec::new(),
            allow_simple_key: true,
            possible_simple_keys: Vec::new(),
        }
    }

    /// Return every character of the text, for writing errors. Returns them.
    pub fn source(&self) -> &[char] {
        self.reader.chars()
    }

    /// Return the next token without taking it. Returns it, or None after the stream end.
    pub fn peek_token(&mut self) -> Scanned<Option<&Token>> {
        while self.need_more_tokens()? {
            self.fetch_more_tokens()?;
        }
        Ok(self.tokens.front())
    }

    /// Take the next token. Returns it, or None after the stream end.
    pub fn get_token(&mut self) -> Scanned<Option<Token>> {
        self.peek_token()?;
        let token = self.tokens.pop_front();
        if token.is_some() {
            self.tokens_taken += 1;
        }
        Ok(token)
    }

    /// Build an error at a mark. Takes the context, its mark, the problem and its mark. Returns it.
    fn error(&self, context: Option<&str>, context_mark: Option<Mark>, problem: &str, problem_mark: Mark) -> YamlError {
        YamlError::marked(self.reader.chars(), context, context_mark, problem, problem_mark)
    }

    fn need_more_tokens(&mut self) -> Scanned<bool> {
        if self.done {
            return Ok(false);
        }
        if self.tokens.is_empty() {
            return Ok(true);
        }
        self.stale_possible_simple_keys()?;
        Ok(self.next_possible_simple_key() == Some(self.tokens_taken))
    }

    fn next_possible_simple_key(&self) -> Option<usize> {
        self.possible_simple_keys.iter().map(|(_, key)| key.token_number).min()
    }

    fn stale_possible_simple_keys(&mut self) -> Scanned<()> {
        let (line, index) = (self.reader.line(), self.reader.index());
        let mut kept = Vec::with_capacity(self.possible_simple_keys.len());
        for (level, key) in std::mem::take(&mut self.possible_simple_keys) {
            if key.line != line || index - key.index > 1024 {
                if key.required {
                    return Err(self.error(Some("while scanning a simple key"), Some(key.mark), "could not find expected ':'", self.reader.mark()));
                }
            } else {
                kept.push((level, key));
            }
        }
        self.possible_simple_keys = kept;
        Ok(())
    }

    fn save_possible_simple_key(&mut self) -> Scanned<()> {
        let required = self.flow_level == 0 && self.indent == self.reader.column() as isize;
        if self.allow_simple_key {
            self.remove_possible_simple_key()?;
            let key = SimpleKey {
                token_number: self.tokens_taken + self.tokens.len(),
                required,
                index: self.reader.index(),
                line: self.reader.line(),
                column: self.reader.column(),
                mark: self.reader.mark(),
            };
            self.possible_simple_keys.push((self.flow_level, key));
        }
        Ok(())
    }

    fn remove_possible_simple_key(&mut self) -> Scanned<()> {
        if let Some(position) = self.possible_simple_keys.iter().position(|(level, _)| *level == self.flow_level) {
            let (_, key) = self.possible_simple_keys.remove(position);
            if key.required {
                return Err(self.error(Some("while scanning a simple key"), Some(key.mark), "could not find expected ':'", self.reader.mark()));
            }
        }
        Ok(())
    }

    fn unwind_indent(&mut self, column: isize) {
        if self.flow_level != 0 {
            return;
        }
        while self.indent > column {
            let mark = self.reader.mark();
            self.indent = self.indents.pop().unwrap_or(-1);
            self.tokens.push_back(Token::new(TokenKind::BlockEnd, mark, mark));
        }
    }

    fn add_indent(&mut self, column: usize) -> bool {
        if self.indent < column as isize {
            self.indents.push(self.indent);
            self.indent = column as isize;
            return true;
        }
        false
    }

    /// Insert a token among those waiting. Takes the token number it gets and the token.
    fn insert_token(&mut self, token_number: usize, token: Token) {
        let at = token_number.saturating_sub(self.tokens_taken).min(self.tokens.len());
        self.tokens.insert(at, token);
    }
}
