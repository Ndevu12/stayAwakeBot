//! Reads the dotted names an argument writes: each name's parts, the calls made on them, and what
//! stands beside it.

use std::ops::Range;

/// One dotted name an argument writes: its parts, the calls made on them, and where it starts
/// and ends.
pub struct NameChain {
    pub parts: Vec<String>,
    pub calls: Vec<PartCall>,
    pub starts_at: usize,
    pub first_part_ends_at: usize,
    pub ends_at: usize,
}

/// A call made on one part of a dotted name: the part's place among the parts, and where its
/// arguments lie.
pub struct PartCall {
    pub part: usize,
    pub arguments: Range<usize>,
}

impl NameChain {
    /// Tells whether the name is an object property's name: one part, after a brace or a comma,
    /// and before a single colon.
    pub fn is_property_name(&self, characters: &[char]) -> bool {
        let before = characters[..self.starts_at].iter().rev().find(|character| !character.is_whitespace());
        let colon = skip_spaces(characters, self.ends_at);
        self.parts.len() == 1 && self.calls.is_empty() && matches!(before, Some('{' | ','))
            && characters.get(colon) == Some(&':') && characters.get(colon + 1) != Some(&':')
    }

    /// Tells whether the name is the condition of a choice between two values: a lone `?` after it.
    pub fn is_condition(&self, characters: &[char]) -> bool {
        let after = skip_spaces(characters, self.ends_at);
        characters.get(after) == Some(&'?') && !matches!(characters.get(after + 1), Some('.' | '?'))
    }

    /// Tells whether one of some operators stands right before or right after the name, past any
    /// spaces and parentheses.
    pub fn beside_any(&self, characters: &[char], operators: &[String]) -> bool {
        let reach = operators.iter().map(|operator| operator.chars().count()).max().unwrap_or(0);
        let mut before_ends = self.starts_at;
        while before_ends > 0 && (characters[before_ends - 1].is_whitespace() || characters[before_ends - 1] == '(') {
            before_ends -= 1;
        }
        let mut after_starts = self.ends_at;
        while characters.get(after_starts).is_some_and(|character| character.is_whitespace() || *character == ')') {
            after_starts += 1;
        }
        let before: String = characters[before_ends.saturating_sub(reach)..before_ends].iter().collect();
        let after: String = characters[after_starts.min(characters.len())..characters.len().min(after_starts + reach)].iter().collect();
        operators.iter().map(|operator| operator.trim()).any(|operator| before.ends_with(operator) || after.starts_with(operator))
    }
}

/// Tells whether a dotted name starts at a place: a name's first letter, after no name and no dot.
pub fn starts_chain(characters: &[char], at: usize) -> bool {
    let starts = characters[at].is_alphabetic() || matches!(characters[at], '_' | '$');
    let before = characters[..at].iter().rev().find(|character| !character.is_whitespace());
    starts && !at.checked_sub(1).is_some_and(|previous| is_name_character(characters[previous])) && !matches!(before, Some('.'))
}

/// Reads the dotted name that starts at a place, past any call or index between its parts.
pub fn chain_at(characters: &[char], start: usize) -> NameChain {
    let (mut parts, mut calls, mut at, mut first_part_ends_at) = (Vec::new(), Vec::new(), start, None);
    loop {
        let part_start = at;
        while at < characters.len() && is_name_character(characters[at]) {
            at += 1;
        }
        parts.push(characters[part_start..at].iter().collect::<String>());
        first_part_ends_at.get_or_insert(at);
        at = skip_spaces(characters, at);
        while matches!(characters.get(at), Some('(' | '[')) {
            let closes = closing(characters, at);
            if characters[at] == '(' {
                calls.push(PartCall { part: parts.len() - 1, arguments: at..closes });
            }
            at = skip_spaces(characters, closes);
        }
        let next = match characters.get(at..at + 2) {
            Some(['?' | '!', '.']) => at + 2,
            _ if characters.get(at) == Some(&'.') => at + 1,
            _ => break,
        };
        at = skip_spaces(characters, next);
        if !characters.get(at).is_some_and(|character| character.is_alphabetic() || matches!(character, '_' | '$')) {
            break;
        }
    }
    NameChain { parts, calls, starts_at: start, first_part_ends_at: first_part_ends_at.unwrap_or(start + 1), ends_at: at }
}

/// Gives the place after the bracket that closes the one at a place, or the end.
fn closing(characters: &[char], opens: usize) -> usize {
    let mut depth = 0usize;
    for (at, character) in characters.iter().enumerate().skip(opens) {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth <= 1 => return at + 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    characters.len()
}

/// Gives the first place at or after a place that is no whitespace.
fn skip_spaces(characters: &[char], mut at: usize) -> usize {
    while characters.get(at).is_some_and(|character| character.is_whitespace()) {
        at += 1;
    }
    at
}

/// Tells whether a character belongs in a name.
fn is_name_character(character: char) -> bool {
    character.is_alphanumeric() || matches!(character, '_' | '$')
}
