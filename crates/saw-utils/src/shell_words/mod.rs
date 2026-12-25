//! Splits a command line into words the way Python's `shlex` splits it in POSIX mode, every run of
//! characters that is not white space one word, and quotes text for a POSIX shell, lone surrogates
//! kept in place as Python keeps them.
//! `quote_keeping_words` splits it the other way, each quoted word kept whole with its quotes.

mod quote_keeping;

pub use quote_keeping::quote_keeping_words;

use crate::characters::is_space;
use crate::encodings::surrogate_text::{SurrogateStr, SurrogateText, SurrogateTextBuilder, joined};

const WHITESPACE: [u32; 4] = [' ' as u32, '\t' as u32, '\r' as u32, '\n' as u32];
const QUOTES: [u32; 2] = ['\'' as u32, '"' as u32];
const PUNCTUATION: [u32; 7] = ['(' as u32, ')' as u32, ';' as u32, '<' as u32, '>' as u32, '|' as u32, '&' as u32];
const COMMENT: u32 = '#' as u32;
const ESCAPE: u32 = '\\' as u32;
const DOUBLE_QUOTE: u32 = '"' as u32;
const NEWLINE: u32 = '\n' as u32;
const QUOTE_SAFE: &str = "%+,-./0123456789:=@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz";

/// Why a command line does not split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitError {
    NoClosingQuotation,
    NoEscapedCharacter,
}

/// How a command line is split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Splitting {
    /// Whether runs of `();<>|&` are words of their own.
    pub operators: bool,
    /// Whether `#` starts a comment that runs to the end of the line.
    pub comments: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Between,
    Word,
    Operator,
    Quoted(u32),
    Escaped(u32),
}

/// Split a command line as `shlex` does in POSIX mode with white-space splitting. Takes the text,
/// which may hold lone surrogates, and how to split it. Returns the words, or why it does not split.
pub fn split<'t>(text: impl Into<SurrogateStr<'t>>, how: Splitting) -> Result<Vec<SurrogateText>, SplitError> {
    split_view(text.into(), how)
}

/// Split a command line into words by shell quoting, at white space when a quote is left open, each
/// lone surrogate written U+FFFD.
pub fn command_words(line: &str) -> Vec<String> {
    match split(line, Splitting { operators: false, comments: false }) {
        Ok(words) => words.iter().map(SurrogateText::with_surrogates_replaced).collect(),
        Err(_) => line.split(is_space).filter(|word| !word.is_empty()).map(String::from).collect(),
    }
}

/// Split borrowed text into words. Takes the text and how. Returns the words, or why it does not split.
fn split_view(text: SurrogateStr<'_>, how: Splitting) -> Result<Vec<SurrogateText>, SplitError> {
    let mut words = Vec::new();
    let mut chars = text.points();
    let mut held: Option<u32> = None;
    let mut state = State::Between;
    loop {
        let mut word = SurrogateTextBuilder::default();
        let mut quoted = false;
        let mut escaped_from = State::Word;
        let ended = loop {
            let next = held.take().or_else(|| chars.next());
            match state {
                State::Between => match next {
                    None => break true,
                    Some(ch) if WHITESPACE.contains(&ch) => {
                        if quoted {
                            break false;
                        }
                    }
                    Some(COMMENT) if how.comments => skip_line(&mut chars),
                    Some(ESCAPE) => {
                        escaped_from = State::Word;
                        state = State::Escaped(ESCAPE);
                    }
                    Some(ch) if how.operators && PUNCTUATION.contains(&ch) => {
                        word.push_code_point(ch);
                        state = State::Operator;
                    }
                    Some(ch) if QUOTES.contains(&ch) => state = State::Quoted(ch),
                    Some(ch) => {
                        word.push_code_point(ch);
                        state = State::Word;
                    }
                },
                State::Quoted(quote) => {
                    quoted = true;
                    match next {
                        None => return Err(SplitError::NoClosingQuotation),
                        Some(ch) if ch == quote => state = State::Word,
                        Some(ESCAPE) if quote == DOUBLE_QUOTE => {
                            escaped_from = state;
                            state = State::Escaped(ESCAPE);
                        }
                        Some(ch) => word.push_code_point(ch),
                    }
                }
                State::Escaped(escape) => {
                    let Some(ch) = next else { return Err(SplitError::NoEscapedCharacter) };
                    if let State::Quoted(quote) = escaped_from
                        && ch != escape
                        && ch != quote
                    {
                        word.push_code_point(escape);
                    }
                    word.push_code_point(ch);
                    state = escaped_from;
                }
                State::Word | State::Operator => match next {
                    None => break true,
                    Some(ch) if WHITESPACE.contains(&ch) => {
                        state = State::Between;
                        if !word.is_empty() || quoted {
                            break false;
                        }
                    }
                    Some(COMMENT) if how.comments => {
                        skip_line(&mut chars);
                        state = State::Between;
                        if !word.is_empty() || quoted {
                            break false;
                        }
                    }
                    Some(ch) if state == State::Operator => {
                        if PUNCTUATION.contains(&ch) {
                            word.push_code_point(ch);
                        } else {
                            held = Some(ch);
                            state = State::Between;
                            break false;
                        }
                    }
                    Some(ch) if QUOTES.contains(&ch) => state = State::Quoted(ch),
                    Some(ESCAPE) => {
                        escaped_from = State::Word;
                        state = State::Escaped(ESCAPE);
                    }
                    Some(ch) if how.operators && PUNCTUATION.contains(&ch) => {
                        held = Some(ch);
                        state = State::Between;
                        if !word.is_empty() || quoted {
                            break false;
                        }
                    }
                    Some(ch) => word.push_code_point(ch),
                },
            }
        };
        if word.is_empty() && !quoted {
            return Ok(words);
        }
        words.push(word.finish());
        if ended {
            return Ok(words);
        }
    }
}

/// Skip the rest of a line and its line break. Takes the code points. Returns nothing.
fn skip_line(chars: &mut impl Iterator<Item = u32>) {
    for ch in chars.by_ref() {
        if ch == NEWLINE {
            break;
        }
    }
}

/// Quote text for a POSIX shell as `shlex.quote` does. Takes the text, which may hold lone
/// surrogates. Returns it bare when every character is safe, else in single quotes.
pub fn quote<'t>(text: impl Into<SurrogateStr<'t>>) -> SurrogateText {
    quote_view(text.into())
}

/// Quote borrowed text for a POSIX shell. Takes the text. Returns it bare or in single quotes.
fn quote_view(text: SurrogateStr<'_>) -> SurrogateText {
    if text.is_empty() {
        return SurrogateText::from("''");
    }
    if text.points().all(|point| char::from_u32(point).is_some_and(|ch| QUOTE_SAFE.contains(ch))) {
        return text.to_text();
    }
    let escaped = text.replace('\'', "'\"'\"'");
    joined([SurrogateStr::Text("'"), escaped.view(), SurrogateStr::Text("'")], "")
}

/// Quote a word for a POSIX shell as `shlex.quote` does: unchanged when it holds only letters,
/// digits and `_@%+=:,./-`, `''` when empty, else in single quotes.
pub fn shell_quoted(word: &str) -> String {
    if word.is_empty() {
        return "''".to_string();
    }
    if word.chars().all(|ch| ch.is_ascii_alphanumeric() || "_@%+=:,./-".contains(ch)) {
        return word.to_string();
    }
    format!("'{}'", word.replace('\'', "'\"'\"'"))
}
