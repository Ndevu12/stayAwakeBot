//! Writes characters and character classes: literals, bracket expressions and the class escapes.

use crate::patterns::PatternError;

use super::Rewriter;

const WORD_CLASS_BODY: &str = r"\p{L}\p{N}_";
const SPACE_CLASS_BODY: &str = r"\s\x{1C}-\x{1F}";

/// A class of single characters: the inside of a bracket expression and whether it is negated.
#[derive(Clone)]
pub(super) struct CharClass {
    pub(super) body: String,
    pub(super) negated: bool,
}

impl CharClass {
    /// Write the class in bracket form. Returns the expression.
    pub(super) fn bracketed(&self) -> String {
        if self.negated { format!("[^{}]", self.body) } else { format!("[{}]", self.body) }
    }

    /// Write the class of every character this class leaves out. Returns the expression.
    pub(super) fn complement(&self) -> String {
        if self.negated { format!("[{}]", self.body) } else { format!("[^{}]", self.body) }
    }
}

/// Write the characters a dotted or dotless I matches beside the ASCII ones when case is ignored.
pub(super) const DOTTED_AND_DOTLESS_I: &str = r"\x{130}\x{131}";

/// Write one character in literal form. Takes the character. Returns the literal.
pub(super) fn literal(ch: char) -> String {
    if ch.is_alphanumeric() || !ch.is_ascii() { ch.to_string() } else { format!(r"\x{{{:X}}}", ch as u32) }
}

/// Name the class a class escape stands for. Takes the letter after the backslash. Returns the
/// class, or None when the escape is not a class.
pub(super) fn class_escape(letter: char) -> Option<CharClass> {
    let (body, negated) = match letter {
        'd' => (r"\d", false),
        'D' => (r"\d", true),
        'w' => (WORD_CLASS_BODY, false),
        'W' => (WORD_CLASS_BODY, true),
        's' => (SPACE_CLASS_BODY, false),
        'S' => (SPACE_CLASS_BODY, true),
        _ => return None,
    };
    Some(CharClass { body: body.to_string(), negated })
}

impl Rewriter<'_> {
    /// Write one character of the pattern, with the dotted and dotless I beside an `i` when case is
    /// ignored. Takes the character. Returns the text.
    pub(super) fn character(&self, ch: char) -> String {
        if self.ignore_case() && ch.eq_ignore_ascii_case(&'i') { format!(r"[iI{DOTTED_AND_DOTLESS_I}]") } else { literal(ch) }
    }

    /// Rewrite a bracket expression. Returns the class.
    pub(super) fn bracket_class(&mut self) -> Result<CharClass, PatternError> {
        self.at += 1;
        let negated = self.peek() == Some('^');
        if negated {
            self.at += 1;
        }
        let mut body = String::new();
        let mut first = true;
        let mut holds_an_i = false;
        loop {
            let Some(ch) = self.peek() else { return Err(self.invalid("an unterminated character set")) };
            if ch == ']' && !first {
                self.at += 1;
                break;
            }
            first = false;
            let low = if ch == '\\' {
                let escaped = self.chars.get(self.at + 1).copied().ok_or_else(|| self.invalid("a trailing backslash"))?;
                if let Some(class) = class_escape(escaped) {
                    self.at += 2;
                    body.push_str(&if class.negated { class.bracketed() } else { class.body });
                    continue;
                }
                if escaped == 'b' {
                    self.at += 2;
                    '\x08'
                } else if "ABZ".contains(escaped) {
                    return Err(self.invalid("a bad escape in a character set"));
                } else {
                    self.escaped_character()?
                }
            } else {
                self.at += 1;
                ch
            };
            if self.peek() == Some('-') && self.chars.get(self.at + 1).is_some_and(|next| *next != ']') {
                self.at += 1;
                let high = if self.peek() == Some('\\') {
                    if self.chars.get(self.at + 1).is_some_and(|ch| class_escape(*ch).is_some()) {
                        return Err(self.invalid("a bad character range"));
                    }
                    if self.chars.get(self.at + 1) == Some(&'b') {
                        self.at += 2;
                        '\x08'
                    } else {
                        self.escaped_character()?
                    }
                } else {
                    let high = self.peek().unwrap_or(low);
                    self.at += 1;
                    high
                };
                if high < low {
                    return Err(self.invalid("a bad character range"));
                }
                holds_an_i |= (low..=high).contains(&'I') || (low..=high).contains(&'i');
                body.push_str(&format!(r"\x{{{:X}}}-\x{{{:X}}}", low as u32, high as u32));
            } else {
                holds_an_i |= low.eq_ignore_ascii_case(&'i');
                body.push_str(&format!(r"\x{{{:X}}}", low as u32));
            }
        }
        if holds_an_i && self.ignore_case() {
            body.push_str(DOTTED_AND_DOTLESS_I);
        }
        Ok(CharClass { body, negated })
    }
}
