//! Splits a line into shell words the way heredoc markers are found in it: quotes and backslash
//! escapes respected anywhere in a word, each kept or dropped on request.

/// Names what a split keeps of the text: its quote characters, its escape characters, or both.
#[derive(Clone, Copy)]
pub(crate) struct Keeping {
    pub quotes: bool,
    pub escapes: bool,
}

/// Splits text into shell words at blanks outside quotes, blanks right after `<<` kept in the word.
/// Gives none for a quote left open.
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
            '\\' => {
                if keeping.escapes {
                    word.push('\\');
                    in_word = true;
                }
                let Some(escaped) = chars.next() else { break };
                word.push(escaped);
            }
            '\'' | '"' => quoted(&mut chars, ch, &mut word, keeping)?,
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

/// Reads a quoted part up to its closing quote, a backslash escaping only inside double quotes.
fn quoted(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, quote: char, word: &mut String, keeping: Keeping) -> Option<()> {
    if keeping.quotes {
        word.push(quote);
    }
    loop {
        match chars.next()? {
            ch if ch == quote => break,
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
    Some(())
}
