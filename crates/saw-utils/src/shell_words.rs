//! Splits a command line into words the way Python's `shlex` splits it in POSIX mode, every run of
//! characters that is not white space one word, and quotes text for a POSIX shell.

const WHITESPACE: [char; 4] = [' ', '\t', '\r', '\n'];
const QUOTES: [char; 2] = ['\'', '"'];
const PUNCTUATION: [char; 7] = ['(', ')', ';', '<', '>', '|', '&'];
const COMMENT: char = '#';
const ESCAPE: char = '\\';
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
    Quoted(char),
    Escaped(char),
}

/// Split a command line as `shlex` does in POSIX mode with white-space splitting. Takes the text
/// and how to split it. Returns the words, or why it does not split.
pub fn split(text: &str, how: Splitting) -> Result<Vec<String>, SplitError> {
    let mut words = Vec::new();
    let mut chars = text.chars().peekable();
    let mut held: Option<char> = None;
    let mut state = State::Between;
    loop {
        let mut word = String::new();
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
                        word.push(ch);
                        state = State::Operator;
                    }
                    Some(ch) if QUOTES.contains(&ch) => state = State::Quoted(ch),
                    Some(ch) => {
                        word.push(ch);
                        state = State::Word;
                    }
                },
                State::Quoted(quote) => {
                    quoted = true;
                    match next {
                        None => return Err(SplitError::NoClosingQuotation),
                        Some(ch) if ch == quote => state = State::Word,
                        Some(ESCAPE) if quote == '"' => {
                            escaped_from = state;
                            state = State::Escaped(ESCAPE);
                        }
                        Some(ch) => word.push(ch),
                    }
                }
                State::Escaped(escape) => {
                    let Some(ch) = next else { return Err(SplitError::NoEscapedCharacter) };
                    if let State::Quoted(quote) = escaped_from
                        && ch != escape
                        && ch != quote
                    {
                        word.push(escape);
                    }
                    word.push(ch);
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
                            word.push(ch);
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
                    Some(ch) => word.push(ch),
                },
            }
        };
        if word.is_empty() && !quoted {
            return Ok(words);
        }
        words.push(word);
        if ended {
            return Ok(words);
        }
    }
}

/// Skip the rest of a line and its line break. Takes the characters. Returns nothing.
fn skip_line(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for ch in chars.by_ref() {
        if ch == '\n' {
            break;
        }
    }
}

/// Quote text for a POSIX shell as `shlex.quote` does. Takes the text. Returns it bare when every
/// character is safe, else in single quotes.
pub fn quote(text: &str) -> String {
    if text.is_empty() {
        return "''".to_string();
    }
    if text.chars().all(|ch| QUOTE_SAFE.contains(ch)) {
        return text.to_string();
    }
    format!("'{}'", text.replace('\'', "'\"'\"'"))
}
