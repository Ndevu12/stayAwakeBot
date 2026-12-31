//! Tells which variable names hold a credential, by the words a signature lists, and which values
//! written out are examples.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError, compiled};

use crate::signatures::Signature;

static EXAMPLE_VALUE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::new(concat!(
        r"(?i)^(?:change[-_]?me|placeholder|example|sample|dummy|secret|password|none|null|undefined|",
        r"your[-_].*|test(?:[-_].*)?|x{2,}|\*+|<.*>|t(?:rue)?|f(?:alse)?|localhost|127\.0\.0\.1)$",
    ))
});

/// Tells whether a written value is an example or a value that is no secret, not a credential.
pub fn is_example_value(value: &str) -> Result<bool, PatternError> {
    compiled(&EXAMPLE_VALUE)?.is_match_at_start(value)
}

/// Tells whether a value is written out in the file: not empty, not a `$` reference to a value kept
/// elsewhere, not a template marker and not an example.
pub fn is_written_out(value: &str) -> Result<bool, PatternError> {
    let value = value.trim();
    if value.is_empty() || value.starts_with('$') || value.contains("{{") {
        return Ok(false);
    }
    Ok(!is_example_value(value)?)
}

/// The words of a variable's name that make it a credential, and those that rule it out.
pub struct CredentialNames {
    words: BTreeSet<String>,
    word_pairs: Vec<(String, String)>,
    ruling_out_words: BTreeSet<String>,
    ruling_out_endings: BTreeSet<String>,
}

impl CredentialNames {
    /// Reads the words a signature lists, in lower case.
    pub fn listed_by(signature: &Signature) -> CredentialNames {
        let listed = |field: &str| -> BTreeSet<String> { signature.fields().listed_names(field).unwrap_or_default().iter().map(|word| word.to_ascii_lowercase()).collect() };
        let word_pairs = listed("credential_word_pairs").iter().filter_map(|pair| pair.split_once(' ')).map(|(first, second)| (first.to_string(), second.to_string())).collect();
        CredentialNames {
            words: listed("credential_words"),
            word_pairs,
            ruling_out_words: listed("not_credential_words"),
            ruling_out_endings: listed("not_credential_endings"),
        }
    }

    /// Tells whether a variable's name says it holds a credential.
    pub fn names_a_credential(&self, name: &str) -> bool {
        let words: Vec<String> = name.split(|letter: char| !letter.is_ascii_alphanumeric()).filter(|word| !word.is_empty()).map(str::to_ascii_lowercase).collect();
        let Some(last) = words.last() else { return false };
        if self.ruling_out_endings.contains(last) || words.iter().any(|word| self.ruling_out_words.contains(word)) {
            return false;
        }
        let pairs_match = words.windows(2).any(|two| self.word_pairs.iter().any(|(first, second)| two[0] == *first && two[1] == *second));
        pairs_match || words.iter().any(|word| self.words.contains(word))
    }
}
