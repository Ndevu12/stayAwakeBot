//! Rewrites the elements of a pattern: groups with their scoped flags, and repetitions.

use crate::patterns::PatternError;

use super::{Flags, Rewriter};

impl Rewriter<'_> {
    /// Rewrite one element of the pattern with its repetition. Returns the rewritten text.
    pub(super) fn element(&mut self) -> Result<String, PatternError> {
        let Some(ch) = self.peek() else { return Err(self.invalid("a missing element")) };
        let atom = match ch {
            '(' => self.group()?,
            '[' => self.bracket_class()?.bracketed(),
            '\\' => self.escape_outside_class()?.0,
            '.' => {
                self.at += 1;
                ".".to_string()
            }
            '^' => {
                self.at += 1;
                "^".to_string()
            }
            '$' => {
                self.at += 1;
                if !self.multiline() {
                    return Err(self.unsupported("an end-of-text anchor inside the pattern"));
                }
                "$".to_string()
            }
            '*' | '+' | '?' => return Err(self.invalid("nothing to repeat")),
            '{' if self.repetition_at(self.at).is_some() => return Err(self.invalid("nothing to repeat")),
            '|' | ')' => return Ok(String::new()),
            other => {
                self.at += 1;
                self.character(other)
            }
        };
        Ok(format!("{atom}{}", self.repetition()?))
    }

    /// Read the counted repetition that starts at a position. Takes the position. Returns its text
    /// in the `regex` syntax and the position after it, or None when the brace is a literal.
    pub(super) fn repetition_at(&self, at: usize) -> Option<(String, usize)> {
        if self.chars.get(at) != Some(&'{') {
            return None;
        }
        let close = at + self.chars[at..].iter().position(|ch| *ch == '}')?;
        let inner: String = self.chars[at + 1..close].iter().collect();
        if !inner.chars().all(|ch| ch.is_ascii_digit() || ch == ',') || inner.matches(',').count() > 1 {
            return None;
        }
        let text = match inner.split_once(',') {
            None if inner.is_empty() => return None,
            None => format!("{{{inner}}}"),
            Some(("", "")) => "*".to_string(),
            Some(("", high)) => format!("{{0,{high}}}"),
            Some((low, high)) => format!("{{{low},{high}}}"),
        };
        Some((text, close + 1))
    }

    /// Read the repetition after an element. Returns its text, empty when there is none.
    pub(super) fn repetition(&mut self) -> Result<String, PatternError> {
        let mut text = match self.peek() {
            Some(ch @ ('*' | '+' | '?')) => {
                self.at += 1;
                ch.to_string()
            }
            Some('{') => match self.repetition_at(self.at) {
                Some((text, after)) => {
                    self.at = after;
                    text
                }
                None => return Ok(String::new()),
            },
            _ => return Ok(String::new()),
        };
        match self.peek() {
            Some('?') => {
                self.at += 1;
                text.push('?');
            }
            Some('+') => return Err(self.unsupported("a possessive repetition")),
            _ => {}
        }
        if matches!(self.peek(), Some('*' | '+' | '?')) || self.repetition_at(self.at).is_some() {
            return Err(self.invalid("a repeated repetition"));
        }
        Ok(text)
    }

    /// Rewrite a parenthesised group. Returns the rewritten group.
    pub(super) fn group(&mut self) -> Result<String, PatternError> {
        self.at += 1;
        let mut open = "(".to_string();
        let mut scoped = None;
        if self.peek() == Some('?') {
            let rest: String = self.chars[self.at..].iter().take(4).collect();
            if rest.starts_with("?:") {
                self.at += 2;
                open = "(?:".to_string();
            } else if rest.starts_with("?P<") {
                let close = self.chars[self.at..].iter().position(|ch| *ch == '>').ok_or_else(|| self.invalid("an unterminated group name"))?;
                let name: String = self.chars[self.at + 3..self.at + close].iter().collect();
                self.at += close + 1;
                open = format!("(?P<{name}>");
            } else if rest.starts_with("?#") {
                let close = self.chars[self.at..].iter().position(|ch| *ch == ')').ok_or_else(|| self.invalid("an unterminated comment"))?;
                self.at += close + 1;
                return Ok(String::new());
            } else if rest.starts_with("?=") || rest.starts_with("?!") || rest.starts_with("?<=") || rest.starts_with("?<!") {
                return Err(self.unsupported("a look-around inside the pattern"));
            } else if rest.starts_with("?P=") {
                return Err(self.unsupported("a back-reference"));
            } else if rest.starts_with("?>") || rest.starts_with("?(") {
                return Err(self.unsupported("an atomic or conditional group"));
            } else {
                let close = self.chars[self.at..].iter().position(|ch| *ch == ':' || *ch == ')').ok_or_else(|| self.invalid("an unknown group"))?;
                let flags: String = self.chars[self.at + 1..self.at + close].iter().collect();
                if self.chars[self.at + close] != ':' || !flags.chars().all(|ch| "imsu-".contains(ch)) || flags.is_empty() {
                    return Err(self.unsupported("an inline flag group"));
                }
                let (on, off) = flags.split_once('-').unwrap_or((&flags, ""));
                let mut current = *self.flags.last().unwrap_or(&Flags { multiline: false, ignore_case: false });
                current.multiline = (current.multiline || on.contains('m')) && !off.contains('m');
                current.ignore_case = (current.ignore_case || on.contains('i')) && !off.contains('i');
                scoped = Some(current);
                self.at += close + 1;
                let written: String = flags.chars().filter(|ch| *ch != 'u').collect();
                open = if written.is_empty() || written == "-" { "(?:".to_string() } else { format!("(?{written}:") };
            }
        }
        if let Some(flags) = scoped {
            self.flags.push(flags);
        }
        let mut inner = String::new();
        loop {
            match self.peek() {
                None => return Err(self.invalid("an unterminated group")),
                Some(')') => {
                    self.at += 1;
                    break;
                }
                Some('|') => {
                    self.at += 1;
                    inner.push('|');
                }
                Some(_) => inner.push_str(&self.element()?),
            }
        }
        if scoped.is_some() {
            self.flags.pop();
        }
        Ok(format!("{open}{inner})"))
    }
}
