//! The heredocs an instruction opens with `<<NAME`, `<<-NAME` or `<<"NAME"`, and their bodies.

use crate::shell_words::quote_keeping_words;

/// Holds one heredoc: its delimiter, whether its body expands variables, whether leading tabs are
/// dropped, the file descriptor written before `<<`, its body as written and its first line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heredoc {
    pub delimiter: String,
    pub expands: bool,
    pub strips_tabs: bool,
    pub descriptor: Option<u32>,
    pub body: String,
    pub line: usize,
}

impl Heredoc {
    /// Gives the body with each line's leading tabs dropped when the heredoc strips them.
    pub fn content(&self) -> String {
        match self.strips_tabs {
            true => self.body.split_inclusive('\n').map(|line| line.trim_start_matches('\t')).collect(),
            false => self.body.clone(),
        }
    }
}

/// Holds a heredoc marker found on an instruction's line, before its body is read.
pub(crate) struct HeredocMarker {
    pub delimiter: String,
    pub expands: bool,
    pub strips_tabs: bool,
    pub descriptor: Option<u32>,
}

/// Finds the heredoc markers on a line, in the order it writes them.
pub(crate) fn heredoc_markers(line: &str) -> Vec<HeredocMarker> {
    if !line.contains("<<") {
        return Vec::new();
    }
    quote_keeping_words(line).unwrap_or_default().iter().filter_map(|word| marker_in(word)).collect()
}

/// Reads one word as `[digits]<<[-]delimiter`. Gives the marker, or none.
pub(crate) fn marker_in(word: &str) -> Option<HeredocMarker> {
    let (digits, after) = word.split_once("<<")?;
    if !digits.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let (strips_tabs, written) = match after.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, after),
    };
    if written.is_empty() || written.contains('<') {
        return None;
    }
    let delimiter: String = unquoted(written)?;
    let expands = !written.contains(['\'', '"']);
    Some(HeredocMarker { delimiter, expands, strips_tabs, descriptor: digits.parse().ok() })
}

/// Drops the quotes and backslashes of a delimiter word. Gives none when it holds blanks.
fn unquoted(written: &str) -> Option<String> {
    let mut delimiter = String::new();
    let mut quote: Option<char> = None;
    let mut chars = written.chars();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (None, '\'' | '"') => quote = Some(ch),
            (Some(open), ch) if ch == open => quote = None,
            (None, ch) if ch.is_whitespace() => return None,
            (None, '\\') => delimiter.extend(chars.next()),
            (_, ch) => delimiter.push(ch),
        }
    }
    (quote.is_none() && !delimiter.is_empty()).then_some(delimiter)
}
