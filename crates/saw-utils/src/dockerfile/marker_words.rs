//! Splits a line into shell words the way BuildKit finds heredoc markers in it: quotes, escapes and
//! `$` references read as its lexer reads them with no variable set, quotes and escapes kept on request.

use std::iter::Peekable;
use std::str::Chars;

use super::expansion::MOST_NESTED_REFERENCES;
use crate::characters::{is_alpha, is_decimal};

const SPECIAL_PARAMETERS: &str = "@*#?-$!0";

/// Names what a split keeps of the text: its quote characters, its escape characters, or both.
#[derive(Clone, Copy)]
pub(crate) struct Keeping {
    pub quotes: bool,
    pub escapes: bool,
}

/// What a reference read gives: its text as written, and whether it read a word of its own, which
/// drops the word in progress as BuildKit's lexer drops it.
struct Reference {
    text: String,
    drops_the_word: bool,
}

/// Splits text into shell words at blanks outside quotes, those right after `<<` kept and those in a
/// `$` reference split at. Gives none for a quote or reference left open, or one written badly.
pub(crate) fn shell_words(text: &str, keeping: Keeping) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            ch if ch.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
                continue;
            }
            '$' => {
                let reference = reference(&mut chars, keeping, 0)?;
                if reference.drops_the_word {
                    word.clear();
                }
                for read in reference.text.chars() {
                    match read.is_whitespace() {
                        true if in_word && !word.is_empty() => {
                            words.push(std::mem::take(&mut word));
                            in_word = false;
                        }
                        true => {}
                        false => {
                            word.push(read);
                            in_word = true;
                        }
                    }
                }
                continue;
            }
            '\\' => {
                if keeping.escapes {
                    word.push('\\');
                    in_word = true;
                }
                let Some(escaped) = chars.next() else { break };
                word.push(escaped);
            }
            '\'' | '"' => {
                let before = word.len();
                if quoted(&mut chars, ch, &mut word, keeping, 0)? {
                    word.drain(..before);
                }
            }
            '<' if chars.peek() == Some(&'<') => {
                word.push_str("<<");
                chars.next();
                while let Some(blank) = chars.next_if(|next| matches!(next, ' ' | '\t' | '\r')) {
                    word.push(blank);
                }
            }
            ch => word.push(ch),
        }
        in_word = true;
    }
    if in_word {
        words.push(word);
    }
    Some(words)
}

/// Reads a quoted part to its closing quote, in double quotes a backslash escaping and a reference read
/// whole. Gives whether a reference read a word of its own, or none for a part left open.
fn quoted(chars: &mut Peekable<Chars<'_>>, quote: char, word: &mut String, keeping: Keeping, depth: usize) -> Option<bool> {
    let mut drops_the_word = false;
    if keeping.quotes {
        word.push(quote);
    }
    loop {
        match chars.next()? {
            ch if ch == quote => break,
            '$' if quote == '"' => {
                let reference = reference(chars, keeping, depth)?;
                drops_the_word |= reference.drops_the_word;
                word.push_str(&reference.text);
            }
            '\\' if quote == '"' => {
                if keeping.escapes {
                    word.push('\\');
                }
                match chars.peek() {
                    Some('"' | '$' | '\\') => word.extend(chars.next()),
                    Some(_) if !keeping.escapes => word.push('\\'),
                    _ => {}
                }
            }
            ch => word.push(ch),
        }
    }
    if keeping.quotes {
        word.push(quote);
    }
    Some(drops_the_word)
}

/// Reads the name after `$` or `${`: digits, one special parameter, or letters, digits and `_`.
fn name(chars: &mut Peekable<Chars<'_>>) -> String {
    let mut name = String::new();
    match chars.peek().copied() {
        Some(first) if is_decimal(first) => name.extend(std::iter::from_fn(|| chars.next_if(|ch| is_decimal(*ch)))),
        Some(first) if SPECIAL_PARAMETERS.contains(first) => name.extend(chars.next()),
        _ => name.extend(std::iter::from_fn(|| chars.next_if(|ch| is_alpha(*ch) || is_decimal(*ch) || *ch == '_'))),
    }
    name
}

/// Reads a reference after its `$` as BuildKit reads one whose variable is unset. Gives none for one
/// left open, written badly, or nested past the most references followed.
fn reference(chars: &mut Peekable<Chars<'_>>, keeping: Keeping, depth: usize) -> Option<Reference> {
    if chars.next_if_eq(&'{').is_none() {
        return Some(Reference { text: format!("${}", name(chars)), drops_the_word: false });
    }
    if depth >= MOST_NESTED_REFERENCES || matches!(chars.peek(), None | Some('{' | '}' | ':')) {
        return None;
    }
    let name = name(chars);
    let word_until = |chars: &mut Peekable<Chars<'_>>, stop: char, escapes: bool| text_until(chars, stop, Keeping { quotes: keeping.quotes, escapes }, depth + 1);
    let text = match chars.next()? {
        '}' => return Some(Reference { text: format!("${{{name}}}"), drops_the_word: false }),
        '/' => {
            chars.next_if_eq(&'/');
            let pattern = word_until(chars, '/', true)?;
            format!("${{{name}/{pattern}/{}}}", word_until(chars, '}', true)?)
        }
        ':' => {
            let modifier = chars.next()?;
            if matches!(modifier, '#' | '%') {
                return None;
            }
            format!("${{{name}:{modifier}{}}}", word_until(chars, '}', false)?)
        }
        modifier @ ('+' | '-' | '?' | '#' | '%') => format!("${{{name}{modifier}{}}}", word_until(chars, '}', matches!(modifier, '#' | '%'))?),
        _ => return None,
    };
    Some(Reference { text, drops_the_word: true })
}

/// Reads the word inside a reference up to `stop`: quotes, escapes and nested references read whole.
/// Gives none when `stop` never comes or a part inside is left open.
fn text_until(chars: &mut Peekable<Chars<'_>>, stop: char, keeping: Keeping, depth: usize) -> Option<String> {
    let mut text = String::new();
    loop {
        match chars.next()? {
            ch if ch == stop => return Some(text),
            '$' => text.push_str(&reference(chars, keeping, depth)?.text),
            quote @ ('\'' | '"') => {
                quoted(chars, quote, &mut text, keeping, depth)?;
            }
            '\\' => {
                if keeping.escapes {
                    text.push('\\');
                }
                text.push(chars.next()?);
            }
            ch => text.push(ch),
        }
    }
}
