//! The `--name[=value]` flags written between an instruction's keyword and its arguments.

/// Holds one flag: its name without the dashes and its value, none for a bare `--name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flag {
    pub name: String,
    pub value: Option<String>,
}

impl Flag {
    /// Reads a flag word such as `--from=build` or `--link`.
    fn from_word(word: &str) -> Flag {
        let written = word.strip_prefix("--").unwrap_or(word);
        match written.split_once('=') {
            Some((name, value)) => Flag { name: name.to_string(), value: Some(value.to_string()) },
            None => Flag { name: written.to_string(), value: None },
        }
    }
}

/// Splits the leading flag words off an instruction's arguments, their quotes and escapes read.
/// Gives the flags and the text after them.
pub(crate) fn split_flags(text: &str, escape: char) -> (Vec<Flag>, &str) {
    let mut flags = Vec::new();
    let mut rest = text.trim_start();
    while rest.starts_with("--") {
        let (word, after) = flag_word(rest, escape);
        rest = after.trim_start();
        if word == "--" {
            break;
        }
        flags.push(Flag::from_word(&word));
    }
    (flags, rest)
}

/// Reads one flag word up to the first blank outside quotes. Gives the word and the text after it.
fn flag_word(text: &str, escape: char) -> (String, &str) {
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.char_indices().peekable();
    while let Some((at, ch)) = chars.next() {
        match (quote, ch) {
            (None, ch) if ch.is_whitespace() => return (word, &text[at..]),
            (None, '\'' | '"') => quote = Some(ch),
            (Some(open), ch) if ch == open => quote = None,
            (_, ch) if ch == escape => {
                if let Some((_, escaped)) = chars.next() {
                    word.push(escaped);
                }
            }
            (_, ch) => word.push(ch),
        }
    }
    (word, "")
}
