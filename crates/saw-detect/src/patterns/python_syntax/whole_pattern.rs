//! Rewrites a whole pattern: its global flags, its opening look-behind, its body and its closing
//! look-ahead.

use crate::patterns::PatternError;

use super::{Rewritten, Rewriter};

const SPAN_GROUP: &str = "saw_span";

impl Rewriter<'_> {
    /// Rewrite the whole pattern. Returns the rewritten pattern.
    pub(super) fn pattern(&mut self) -> Result<Rewritten, PatternError> {
        let mut global = String::new();
        if self.ignore_case() {
            global.push('i');
        }
        while self.starts_with("(?") && self.chars.get(self.at + 2).is_some_and(|ch| "aiLmsux".contains(*ch)) {
            let close = self.chars[self.at + 2..].iter().position(|ch| !"aiLmsux".contains(*ch)).map(|n| self.at + 2 + n);
            if close.map(|at| self.chars[at]) != Some(')') {
                break;
            }
            for flag in self.chars[self.at + 2..close.unwrap_or(self.at)].to_vec() {
                match flag {
                    'i' => {
                        global.push('i');
                        self.flags[0].ignore_case = true;
                    }
                    'm' => {
                        global.push('m');
                        self.flags[0].multiline = true;
                    }
                    's' => global.push('s'),
                    'u' => {}
                    'x' => return Err(self.unsupported("verbose mode")),
                    'a' => return Err(self.unsupported("ASCII-only classes")),
                    _ => return Err(self.invalid("a locale flag in a text pattern")),
                }
            }
            self.at = close.unwrap_or(self.at) + 1;
        }
        let mut prefix = None;
        if self.starts_with("(?<!") || self.starts_with("(?<=") {
            let negative = self.chars[self.at + 3] == '!';
            self.at += 4;
            let class = self.single_character()?;
            if self.peek() != Some(')') {
                return Err(self.unsupported("a look-behind wider than one character"));
            }
            self.at += 1;
            prefix = Some(if negative {
                (format!(r"(?:\A|{})", class.complement()), class.complement())
            } else {
                (class.bracketed(), class.bracketed())
            });
        }
        let mut suffix = None;
        let mut top_level_alternation = false;
        let mut body = String::new();
        while let Some(ch) = self.peek() {
            if ch == '|' {
                top_level_alternation = true;
                self.at += 1;
                body.push('|');
            } else if ch == ')' {
                return Err(self.invalid("an unbalanced parenthesis"));
            } else if self.starts_with("(?=") || self.starts_with("(?!") {
                suffix = Some(self.trailing_lookahead()?);
            } else if ch == '$' && !self.multiline() && self.at + 1 == self.chars.len() {
                self.at += 1;
                suffix = Some(r"\n?\z".to_string());
            } else {
                body.push_str(&self.element()?);
            }
        }
        if (prefix.is_some() || suffix.is_some()) && top_level_alternation {
            return Err(self.unsupported("a look-around beside an alternation"));
        }
        let mut distinct = String::new();
        for flag in global.chars() {
            if !distinct.contains(flag) {
                distinct.push(flag);
            }
        }
        let flags = if distinct.is_empty() { String::new() } else { format!("(?{distinct})") };
        if prefix.is_none() && suffix.is_none() {
            return Ok(Rewritten { pattern: format!("{flags}{body}"), past_the_start: None, span_group: None });
        }
        let suffix = suffix.unwrap_or_default();
        let around = |before: &str| format!("{flags}{before}(?P<{SPAN_GROUP}>{body}){suffix}");
        Ok(Rewritten {
            pattern: around(prefix.as_ref().map_or("", |(anywhere, _)| anywhere)),
            past_the_start: prefix.as_ref().map(|(_, inside)| around(inside)),
            span_group: Some(SPAN_GROUP),
        })
    }
}
