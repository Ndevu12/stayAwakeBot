//! Reads one Dockerfile word into the text the builder makes of it: quotes and escapes removed,
//! and `$NAME`, `${NAME}` and `${NAME:-word}`-style references replaced from the variables given.

use crate::characters::{is_alpha, is_decimal};

const SPECIAL_PARAMETERS: &str = "@*#?-$!0";
pub(crate) const MOST_NESTED_REFERENCES: usize = 64;

/// The most characters one word may take from variables, the rest of a longer value cut off.
pub const MOST_SUBSTITUTED_CHARACTERS: usize = 1 << 13;

/// Holds a word read: its text, the names it refers to, those with no value it rests on (not one a
/// `-` fallback stands in for), not applied exactly or written badly, and whether any was cut short.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expanded {
    pub text: String,
    pub referenced: Vec<String>,
    pub unresolved: Vec<String>,
    pub inexact: Vec<String>,
    pub malformed: Vec<String>,
    pub cut_short: bool,
    pub names_cut_short: bool,
}

/// Reads a word, each variable looked up in `lookup`. Gives the word and what its references found.
pub fn expand_word<'v>(text: &str, escape: char, lookup: &dyn Fn(&str) -> Option<&'v str>) -> Expanded {
    expand_word_within(text, escape, lookup, MOST_SUBSTITUTED_CHARACTERS)
}

/// Reads a word, taking at most `room` characters from variables.
pub(crate) fn expand_word_within<'v>(text: &str, escape: char, lookup: &dyn Fn(&str) -> Option<&'v str>, room: usize) -> Expanded {
    let mut lexer = Lexer { chars: text.chars().collect(), at: 0, escape, lookup, nesting: 0, room, found: Expanded::default() };
    let word = lexer.until(None);
    Expanded { text: word, ..lexer.found }
}

/// Names the variables a word refers to, in the order it writes them.
pub fn variable_references(text: &str, escape: char) -> Vec<String> {
    expand_word(text, escape, &|_| None).referenced
}

struct Lexer<'l, 'v> {
    chars: Vec<char>,
    at: usize,
    escape: char,
    lookup: &'l dyn Fn(&str) -> Option<&'v str>,
    nesting: usize,
    room: usize,
    found: Expanded,
}

impl<'v> Lexer<'_, 'v> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn take(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.at += 1;
        Some(ch)
    }

    /// Reads up to `stop` outside quotes, or to the end.
    fn until(&mut self, stop: Option<char>) -> String {
        let mut word = String::new();
        while let Some(ch) = self.peek() {
            if Some(ch) == stop {
                break;
            }
            self.at += 1;
            match ch {
                '\'' => self.single_quoted(&mut word),
                '"' => self.double_quoted(&mut word),
                '$' => self.dollar(&mut word),
                ch if ch == self.escape => word.extend(self.take()),
                ch => word.push(ch),
            }
        }
        word
    }

    fn single_quoted(&mut self, word: &mut String) {
        while let Some(ch) = self.take() {
            if ch == '\'' {
                return;
            }
            word.push(ch);
        }
        self.found.inexact.push(String::from("'"));
    }

    fn double_quoted(&mut self, word: &mut String) {
        while let Some(ch) = self.take() {
            match ch {
                '"' => return,
                '$' => self.dollar(word),
                ch if ch == self.escape => match self.peek() {
                    Some(next) if next == '"' || next == '$' || next == self.escape => word.extend(self.take()),
                    Some(_) => word.push(ch),
                    None => {}
                },
                ch => word.push(ch),
            }
        }
        self.found.inexact.push(String::from("\""));
    }

    fn name(&mut self) -> String {
        let mut name = String::new();
        match self.peek() {
            Some(first) if is_decimal(first) => {
                while let Some(digit) = self.peek().filter(|ch| is_decimal(*ch)) {
                    name.push(digit);
                    self.at += 1;
                }
            }
            Some(first) if SPECIAL_PARAMETERS.contains(first) => name.extend(self.take()),
            _ => {
                while let Some(ch) = self.peek().filter(|ch| is_alpha(*ch) || is_decimal(*ch) || *ch == '_') {
                    name.push(ch);
                    self.at += 1;
                }
            }
        }
        name
    }

    fn value_of(&mut self, name: &str) -> Option<&'v str> {
        self.found.referenced.push(name.to_string());
        (self.lookup)(name)
    }

    /// Notes a name whose missing value the word rests on.
    fn rests_on(&mut self, name: &str, value: Option<&str>) {
        if value.is_none() {
            self.found.unresolved.push(name.to_string());
        }
    }

    /// Adds a variable's value to the word, cut at the characters left to substitute.
    fn substitute(&mut self, word: &mut String, value: &str) {
        let mut cut = value.len().min(self.room);
        while !value.is_char_boundary(cut) {
            cut -= 1;
        }
        self.found.cut_short |= cut < value.len();
        self.room -= cut;
        word.push_str(&value[..cut]);
    }

    fn dollar(&mut self, word: &mut String) {
        if self.peek() != Some('{') {
            let name = self.name();
            match name.is_empty() {
                true => word.push('$'),
                false => {
                    let value = self.value_of(&name);
                    self.rests_on(&name, value);
                    self.substitute(word, value.unwrap_or_default());
                }
            }
            return;
        }
        self.at += 1;
        let name = self.name();
        if name.is_empty() {
            self.found.inexact.push(String::from("${"));
            self.found.malformed.push(String::from("${"));
            return;
        }
        let value = self.value_of(&name);
        let colon = self.peek() == Some(':');
        if colon {
            self.at += 1;
        }
        let operator = self.take();
        if operator == Some('}') || operator.is_none() {
            if colon || operator.is_none() {
                self.found.malformed.push(name.clone());
                self.found.inexact.push(name.clone());
            }
            self.rests_on(&name, value);
            return self.substitute(word, value.unwrap_or_default());
        }
        if self.nesting == MOST_NESTED_REFERENCES {
            self.rests_on(&name, value);
            self.found.inexact.push(name);
            self.at = self.chars.len();
            return;
        }
        let (room_before, cut_short_before) = (self.room, self.found.cut_short);
        self.nesting += 1;
        let alternative = self.until(Some('}'));
        self.nesting -= 1;
        let closed = self.take() == Some('}');
        let known_operator = matches!(operator, Some('-' | '+' | '?')) || (!colon && matches!(operator, Some('#' | '%' | '/')));
        if !closed || !known_operator {
            self.found.malformed.push(name.clone());
        }
        let set = value.is_some_and(|text| !colon || !text.is_empty());
        let alternative_used = matches!((operator, closed, set), (Some('-'), true, false) | (Some('+'), true, true));
        if !alternative_used {
            (self.room, self.found.cut_short) = (room_before, cut_short_before);
        }
        if !matches!((operator, closed), (Some('-'), true)) {
            self.rests_on(&name, value);
        }
        match (operator, closed, set) {
            (Some('-' | '?'), true, true) => self.substitute(word, value.unwrap_or_default()),
            _ if alternative_used => word.push_str(&alternative),
            (Some('+'), true, false) => {}
            _ => {
                self.found.inexact.push(name);
                self.substitute(word, value.unwrap_or_default());
            }
        }
    }
}
