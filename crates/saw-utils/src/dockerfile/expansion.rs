//! Reads one Dockerfile word into the text the builder makes of it: quotes and escapes removed,
//! and `$NAME`, `${NAME}` and `${NAME:-word}`-style references replaced from the variables given.

const SPECIAL_PARAMETERS: &str = "@*#?-$!0";
const MOST_NESTED_REFERENCES: usize = 64;

/// Holds the text the builder makes of a word, the variables it names, the ones with no value, and
/// the references the reader could not apply exactly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expanded {
    pub text: String,
    pub referenced: Vec<String>,
    pub unresolved: Vec<String>,
    pub inexact: Vec<String>,
}

/// Reads a word, each variable looked up in `lookup`. Gives the word and what its references found.
pub fn expand_word(text: &str, escape: char, lookup: &dyn Fn(&str) -> Option<String>) -> Expanded {
    let mut lexer = Lexer { chars: text.chars().collect(), at: 0, escape, lookup, nesting: 0, found: Expanded::default() };
    let word = lexer.until(None);
    Expanded { text: word, ..lexer.found }
}

/// Names the variables a word refers to, in the order it writes them.
pub fn variable_references(text: &str, escape: char) -> Vec<String> {
    expand_word(text, escape, &|_| None).referenced
}

struct Lexer<'l> {
    chars: Vec<char>,
    at: usize,
    escape: char,
    lookup: &'l dyn Fn(&str) -> Option<String>,
    nesting: usize,
    found: Expanded,
}

impl Lexer<'_> {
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
            Some(first) if first.is_ascii_digit() => {
                while let Some(digit) = self.peek().filter(char::is_ascii_digit) {
                    name.push(digit);
                    self.at += 1;
                }
            }
            Some(first) if SPECIAL_PARAMETERS.contains(first) => name.extend(self.take()),
            _ => {
                while let Some(ch) = self.peek().filter(|ch| ch.is_alphanumeric() || *ch == '_') {
                    name.push(ch);
                    self.at += 1;
                }
            }
        }
        name
    }

    fn value_of(&mut self, name: &str) -> Option<String> {
        self.found.referenced.push(name.to_string());
        let value = (self.lookup)(name);
        if value.is_none() {
            self.found.unresolved.push(name.to_string());
        }
        value
    }

    fn dollar(&mut self, word: &mut String) {
        if self.peek() != Some('{') {
            let name = self.name();
            match name.is_empty() {
                true => word.push('$'),
                false => word.push_str(&self.value_of(&name).unwrap_or_default()),
            }
            return;
        }
        self.at += 1;
        let name = self.name();
        if name.is_empty() {
            self.found.inexact.push(String::from("${"));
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
                self.found.inexact.push(name);
            }
            return word.push_str(&value.unwrap_or_default());
        }
        if self.nesting == MOST_NESTED_REFERENCES {
            self.found.inexact.push(name);
            self.at = self.chars.len();
            return;
        }
        self.nesting += 1;
        let alternative = self.until(Some('}'));
        self.nesting -= 1;
        let closed = self.take() == Some('}');
        let set = value.as_deref().is_some_and(|text| !colon || !text.is_empty());
        match (operator, closed, set) {
            (Some('-' | '?'), true, true) => word.push_str(&value.unwrap_or_default()),
            (Some('-'), true, false) | (Some('+'), true, true) => word.push_str(&alternative),
            (Some('+'), true, false) => {}
            _ => {
                self.found.inexact.push(name);
                word.push_str(&value.unwrap_or_default());
            }
        }
    }
}
