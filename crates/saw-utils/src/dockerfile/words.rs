//! The words of `ENV`, `LABEL` and `ARG`, split at blanks outside quotes with their quotes and
//! escapes kept, and the `name=value` pairs they spell.

use super::notes::ReadProblem;

const LEGACY_BLANKS: [char; 5] = [' ', '\t', '\u{b}', '\u{c}', '\r'];

/// Holds one `name=value` pair of `ENV` or `LABEL`: the name, the value as written and the
/// variables the value names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyValue {
    pub key: String,
    pub raw_value: String,
    pub references: Vec<String>,
}

/// Holds one `ARG` declaration: its name, its default as written and the variables the default names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgDeclaration {
    pub name: String,
    pub raw_default: Option<String>,
    pub references: Vec<String>,
}

/// Splits text into words at blanks outside quotes, each word keeping its quotes and escapes.
pub(crate) fn quote_keeping_words(text: &str, escape: char) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if quote.is_none() && ch.is_whitespace() {
            if started {
                words.push(std::mem::take(&mut word));
                started = false;
            }
            continue;
        }
        started = true;
        match quote {
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            Some(open) if ch == open => quote = None,
            _ => {}
        }
        if ch == escape && quote != Some('\'') {
            let Some(escaped) = chars.next() else { break };
            word.push(ch);
            word.push(escaped);
            continue;
        }
        word.push(ch);
    }
    if started {
        words.push(word);
    }
    words
}

/// Reads the pairs of `ENV` or `LABEL`, the legacy `ENV name value` form included. Gives the
/// pairs read and the problem that stopped the rest.
pub(crate) fn pairs(text: &str, escape: char, references: impl Fn(&str) -> Vec<String>) -> (Vec<KeyValue>, Option<ReadProblem>) {
    let words = quote_keeping_words(text, escape);
    let Some(first) = words.first() else { return (Vec::new(), Some(ReadProblem::MissingArguments(String::new()))) };
    let pair = |key: &str, raw_value: &str| KeyValue { key: key.to_string(), raw_value: raw_value.to_string(), references: references(raw_value) };
    if !first.contains('=') {
        let Some((key, value)) = text.split_once(LEGACY_BLANKS) else {
            return (Vec::new(), Some(ReadProblem::MissingArguments(String::new())));
        };
        return (vec![pair(key, value.trim_start_matches(LEGACY_BLANKS))], None);
    }
    let mut read = Vec::new();
    for word in &words {
        let Some((key, value)) = word.split_once('=') else { return (read, Some(ReadProblem::PairWithoutEquals(word.clone()))) };
        read.push(pair(key, value));
    }
    (read, None)
}

/// Reads the declarations of `ARG`, each `name` or `name=default`.
pub(crate) fn arg_declarations(text: &str, escape: char, references: impl Fn(&str) -> Vec<String>) -> Vec<ArgDeclaration> {
    let declaration = |word: &String| match word.split_once('=') {
        Some((name, default)) => ArgDeclaration { name: name.to_string(), raw_default: Some(default.to_string()), references: references(default) },
        None => ArgDeclaration { name: word.clone(), raw_default: None, references: Vec::new() },
    };
    quote_keeping_words(text, escape).iter().map(declaration).collect()
}

/// Splits text at runs of blanks, as `FROM`, `EXPOSE` and the shell form of `COPY` are split.
pub(crate) fn blank_separated(text: &str) -> Vec<String> {
    text.split(LEGACY_BLANKS).filter(|word| !word.is_empty()).map(String::from).collect()
}
