//! Tells whether an argument of a log call writes a credential-named value, by the names its
//! signature states as data.

use saw_utils::patterns::PatternError;

use crate::signatures::Signature;

/// The names a signature calls credentials, and the names and operators that mark an argument as
/// writing no credential value.
pub struct CredentialNames {
    credential_words: Vec<String>,
    reference_endings: Vec<String>,
    value_endings: Vec<String>,
    value_hiding_calls: Vec<String>,
    value_hiding_operators: Vec<String>,
}

/// One dotted name an argument writes: its parts, and the parenthesis of the call it ends in.
struct NameChain {
    parts: Vec<String>,
    call_opens_at: Option<usize>,
    first_part_ends_at: usize,
}

impl CredentialNames {
    /// Gives the names a signature states, or the error for a field that is not a list of text.
    pub fn of(signature: &Signature) -> Result<CredentialNames, PatternError> {
        let compact = |field: &str| -> Result<Vec<String>, PatternError> { Ok(signature.text_list(field)?.iter().map(|name| compacted(name)).collect()) };
        Ok(CredentialNames {
            credential_words: compact("credential_words")?,
            reference_endings: compact("reference_endings")?,
            value_endings: compact("value_endings")?,
            value_hiding_calls: compact("value_hiding_calls")?,
            value_hiding_operators: signature.text_list("value_hiding_operators")?,
        })
    }

    /// Gives the first credential-named value an argument writes, none for an argument that only
    /// names the concept.
    pub fn credential_in(&self, argument: &str) -> Option<String> {
        if self.value_hiding_operators.iter().any(|operator| argument.contains(operator.as_str())) {
            return None;
        }
        let characters: Vec<char> = argument.chars().collect();
        let (mut at, mut hidden_until) = (0usize, 0usize);
        while at < characters.len() {
            if at < hidden_until || !starts_chain(&characters, at) {
                at += 1;
                continue;
            }
            let chain = chain_at(&characters, at);
            let last = chain.parts.last().map_or("", String::as_str);
            match chain.call_opens_at {
                Some(opens) if self.hides_values(last) => hidden_until = closing(&characters, opens),
                _ if self.is_credential(last) => return Some(chain.parts.join(".")),
                _ => {}
            }
            at = chain.first_part_ends_at;
        }
        None
    }

    /// Tells whether a name holds a credential: a credential word ends it, before any value ending,
    /// and no reference ending closes it.
    fn is_credential(&self, name: &str) -> bool {
        let whole = compacted(name);
        if self.reference_endings.iter().any(|ending| whole.ends_with(ending.as_str())) {
            return false;
        }
        let mut words = words_of(name);
        loop {
            if self.ends_in_credential_word(&words) {
                return true;
            }
            match words.last() {
                Some(last) if words.len() > 1 && self.value_endings.contains(last) => words.pop(),
                _ => return false,
            };
        }
    }

    /// Tells whether the last words of a name spell a credential word, or its last word ends in one.
    fn ends_in_credential_word(&self, words: &[String]) -> bool {
        let Some(last) = words.last() else { return false };
        let ending = |first: usize| words[first..].concat();
        self.credential_words.iter().any(|credential| last.ends_with(credential.as_str()) || (0..words.len()).any(|first| ending(first) == *credential))
    }

    /// Tells whether a call of the given name hides the value of its arguments.
    fn hides_values(&self, name: &str) -> bool {
        let first_word = words_of(name).into_iter().next().unwrap_or_default();
        self.value_hiding_calls.iter().any(|call| *call == first_word || *call == compacted(name))
    }
}

/// Tells whether a dotted name starts at a place: a name's first letter, after no name and no dot.
fn starts_chain(characters: &[char], at: usize) -> bool {
    let starts = characters[at].is_alphabetic() || matches!(characters[at], '_' | '$');
    let before = characters[..at].iter().rev().find(|character| !character.is_whitespace());
    starts && !at.checked_sub(1).is_some_and(|previous| is_name_character(characters[previous])) && !matches!(before, Some('.'))
}

/// Reads the dotted name that starts at a place, past any call or index between its parts.
fn chain_at(characters: &[char], start: usize) -> NameChain {
    let (mut parts, mut at, mut first_part_ends_at) = (Vec::new(), start, None);
    let mut call_opens_at;
    loop {
        let part_start = at;
        while at < characters.len() && is_name_character(characters[at]) {
            at += 1;
        }
        parts.push(characters[part_start..at].iter().collect::<String>());
        first_part_ends_at.get_or_insert(at);
        call_opens_at = None;
        at = skip_spaces(characters, at);
        while matches!(characters.get(at), Some('(' | '[')) {
            call_opens_at = (characters[at] == '(').then_some(at);
            at = skip_spaces(characters, closing(characters, at));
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
    NameChain { parts, call_opens_at, first_part_ends_at: first_part_ends_at.unwrap_or(start + 1) }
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

/// Gives a name in lower case with no separators.
fn compacted(name: &str) -> String {
    name.chars().filter(|character| character.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

/// Gives the words of a name, split at separators and at each change to a capital, in lower case.
fn words_of(name: &str) -> Vec<String> {
    let characters: Vec<char> = name.chars().collect();
    let mut words: Vec<String> = vec![String::new()];
    for (at, &character) in characters.iter().enumerate() {
        if !character.is_alphanumeric() {
            words.push(String::new());
            continue;
        }
        let previous = at.checked_sub(1).map(|before| characters[before]);
        let next_is_lower = characters.get(at + 1).is_some_and(|after| after.is_lowercase());
        let starts_word = character.is_uppercase()
            && previous.is_some_and(|before| before.is_lowercase() || before.is_ascii_digit() || (before.is_uppercase() && next_is_lower));
        if starts_word {
            words.push(String::new());
        }
        words.last_mut().expect("one word is always open").extend(character.to_lowercase());
    }
    words.into_iter().filter(|word| !word.is_empty()).collect()
}
