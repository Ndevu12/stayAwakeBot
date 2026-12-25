//! Splits a command line into words, each quoted word kept whole with its quotes.

const SPLIT_WHITESPACE: [char; 4] = [' ', '\t', '\r', '\n'];
const QUOTES: [char; 2] = ['\'', '"'];

/// Split text into words: a quoted word keeps its quotes and ends at its closing quote, and a quote
/// inside a word is an ordinary character. Gives none for a quoted word left open.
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
