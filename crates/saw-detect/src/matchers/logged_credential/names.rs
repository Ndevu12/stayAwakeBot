//! Tells whether an argument of a log call writes a credential-named value, by the names its
//! signature states as data.

use std::ops::Range;

use saw_utils::patterns::PatternError;

use super::chains::{NameChain, chain_at, starts_chain};
use crate::signatures::Signature;

/// The names a signature calls credentials, and the calls and operators that keep a value they
/// take from being written.
pub struct CredentialNames {
    credential_words: Vec<String>,
    reference_endings: Vec<String>,
    value_endings: Vec<String>,
    value_hiding_calls: Vec<String>,
    value_hiding_operators: Vec<String>,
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
        let characters: Vec<char> = argument.chars().collect();
        let (mut at, mut hidden) = (0usize, Vec::<Range<usize>>::new());
        while at < characters.len() {
            if hidden.iter().any(|arguments| arguments.contains(&at)) || !starts_chain(&characters, at) {
                at += 1;
                continue;
            }
            let chain = chain_at(&characters, at);
            hidden.extend(chain.calls.iter().filter(|call| self.hides_values(&chain.parts[call.part])).map(|call| call.arguments.clone()));
            if self.writes_credential(&characters, &chain) {
                return Some(chain.parts.join("."));
            }
            at = chain.first_part_ends_at;
        }
        None
    }

    /// Tells whether a dotted name writes a credential value: its last part holds one, and it is no
    /// value-hiding call, property name, condition of a choice or operand of a value-hiding operator.
    fn writes_credential(&self, characters: &[char], chain: &NameChain) -> bool {
        let last = chain.parts.last().map_or("", String::as_str);
        let hiding_call = chain.calls.last().is_some_and(|call| call.part + 1 == chain.parts.len()) && self.hides_values(last);
        self.is_credential(last) && !hiding_call && !chain.is_property_name(characters) && !chain.is_condition(characters)
            && !chain.beside_any(characters, &self.value_hiding_operators)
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
