//! Splits a Windows command line into the program it runs and that program's arguments.

use super::text::stripped;

/// The extensions of the programs and scripts Windows runs.
pub const RUNNABLE_EXTENSIONS: [&str; 13] =
    [".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".scr", ".lnk"];

const SPLIT_WHITESPACE: [char; 4] = [' ', '\t', '\r', '\n'];
const QUOTES: [char; 2] = ['\'', '"'];

/// Tell whether a word names a runnable file by its extension, in any case. Takes the word.
/// Returns the answer.
pub fn ends_runnable(word: &str) -> bool {
    let low = word.to_lowercase();
    RUNNABLE_EXTENSIONS.iter().any(|extension| low.ends_with(extension))
}

/// Split a Windows command line into the program and its arguments, as CreateProcess reads the
/// program: a quoted first word, else everything up to the first word with a runnable extension,
/// else the first word. Takes the command line. Returns the words, none for an empty line.
pub fn split_command(command: &str) -> Vec<String> {
    let command = stripped(command);
    if command.is_empty() {
        return Vec::new();
    }
    let (program, rest) = if let Some(after_quote) = command.strip_prefix('"') {
        match after_quote.find('"') {
            Some(end) => (after_quote[..end].to_string(), after_quote[end + 1..].to_string()),
            None => (after_quote.to_string(), String::new()),
        }
    } else {
        let words: Vec<&str> = command.split(' ').collect();
        let cut = words.iter().position(|word| ends_runnable(word)).unwrap_or(0);
        (words[..=cut].join(" "), words[cut + 1..].join(" "))
    };
    let arguments = if stripped(&rest).is_empty() {
        Vec::new()
    } else {
        quote_keeping_words(&rest).unwrap_or_else(|| rest.split(saw_utils::characters::is_space).filter(|word| !word.is_empty()).map(str::to_string).collect())
    };
    let mut argv = vec![program];
    argv.extend(arguments);
    argv
}

/// Split text into words as Python's `shlex.split(text, posix=False)` does: a quoted word keeps its
/// quotes and ends at its closing quote, and a quote inside a word is an ordinary character. Takes
/// the text. Returns the words, or none when a quoted word is never closed.
pub fn quote_keeping_words(text: &str) -> Option<Vec<String>> {
    enum State {
        Between,
        Word,
        Quoted(char),
    }
    let mut words = Vec::new();
    let mut token = String::new();
    let mut state = State::Between;
    for ch in text.chars() {
        match state {
            State::Between => {
                if SPLIT_WHITESPACE.contains(&ch) {
                    continue;
                }
                token.push(ch);
                state = if QUOTES.contains(&ch) { State::Quoted(ch) } else { State::Word };
            }
            State::Word => {
                if SPLIT_WHITESPACE.contains(&ch) {
                    words.push(std::mem::take(&mut token));
                    state = State::Between;
                } else {
                    token.push(ch);
                }
            }
            State::Quoted(quote) => {
                token.push(ch);
                if ch == quote {
                    words.push(std::mem::take(&mut token));
                    state = State::Between;
                }
            }
        }
    }
    match state {
        State::Quoted(_) => None,
        State::Word => {
            words.push(token);
            Some(words)
        }
        State::Between => Some(words),
    }
}
