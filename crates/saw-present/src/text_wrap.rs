//! Wraps text into lines exactly as Python's `textwrap` does with its default settings.

const WHITESPACE: [char; 6] = ['\t', '\n', '\u{b}', '\u{c}', '\r', ' '];
const TAB_STOP: usize = 8;

/// Wrap text into lines no wider than a width. Takes the text and the width in characters.
/// Returns the lines.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    wrap_indented(text, width, "", "")
}

/// Wrap text into one block whose lines start with the given indents. Takes the text, the width,
/// the first line's indent and every later line's indent. Returns the block.
pub fn fill(text: &str, width: usize, initial_indent: &str, subsequent_indent: &str) -> String {
    wrap_indented(text, width, initial_indent, subsequent_indent).join("\n")
}

fn wrap_indented(text: &str, width: usize, initial_indent: &str, subsequent_indent: &str) -> Vec<String> {
    let mut chunks: Vec<Vec<char>> = split_into_chunks(&munged(text));
    chunks.reverse();
    let mut lines = Vec::new();
    while !chunks.is_empty() {
        let indent = if lines.is_empty() { initial_indent } else { subsequent_indent };
        let line_width = width.saturating_sub(indent.chars().count());
        if !lines.is_empty() && chunks.last().is_some_and(|chunk| is_blank(chunk)) {
            chunks.pop();
        }
        let mut line: Vec<Vec<char>> = Vec::new();
        let mut length = 0;
        while let Some(chunk) = chunks.last() {
            if length + chunk.len() <= line_width {
                length += chunk.len();
                line.push(chunks.pop().unwrap_or_default());
            } else {
                break;
            }
        }
        if chunks.last().is_some_and(|chunk| chunk.len() > line_width) {
            break_long_word(&mut chunks, &mut line, length, line_width);
        }
        if line.last().is_some_and(|chunk| is_blank(chunk)) {
            line.pop();
        }
        if !line.is_empty() {
            let body: String = line.iter().flatten().collect();
            lines.push(format!("{indent}{body}"));
        }
    }
    lines
}

fn munged(text: &str) -> Vec<char> {
    let mut expanded = Vec::new();
    for c in text.chars() {
        if c == '\t' {
            let column = expanded.iter().rev().take_while(|seen| **seen != '\n' && **seen != '\r').count();
            expanded.extend(std::iter::repeat_n(' ', TAB_STOP - column % TAB_STOP));
        } else if WHITESPACE.contains(&c) {
            expanded.push(' ');
        } else {
            expanded.push(c);
        }
    }
    expanded
}

fn is_blank(chunk: &[char]) -> bool {
    chunk.iter().all(|c| c.is_whitespace())
}

fn break_long_word(chunks: &mut [Vec<char>], line: &mut Vec<Vec<char>>, length: usize, width: usize) {
    let space_left = if width < 1 { 1 } else { width - length };
    let Some(chunk) = chunks.last_mut() else { return };
    if space_left == 0 {
        return;
    }
    let mut end = space_left;
    if chunk.len() > space_left {
        if let Some(hyphen) = chunk[..space_left].iter().rposition(|c| *c == '-') {
            if hyphen > 0 && chunk[..hyphen].iter().any(|c| *c != '-') {
                end = hyphen + 1;
            }
        }
    }
    let end = end.min(chunk.len());
    line.push(chunk[..end].to_vec());
    chunk.drain(..end);
}

fn is_space(c: char) -> bool {
    WHITESPACE.contains(&c)
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn is_letter(c: char) -> bool {
    is_word(c) && !c.is_ascii_digit()
}

fn is_word_punctuation(c: char) -> bool {
    is_word(c) || matches!(c, '!' | '"' | '\'' | '&' | '.' | ',' | '?')
}

fn letter_at(text: &[char], index: Option<usize>) -> bool {
    index.and_then(|i| text.get(i)).is_some_and(|c| is_letter(*c))
}

fn breaks_after_hyphen(text: &[char], hyphen: usize) -> bool {
    let two_letters_before = letter_at(text, hyphen.checked_sub(2)) && letter_at(text, hyphen.checked_sub(1));
    let letter_hyphen_letter_before = letter_at(text, hyphen.checked_sub(3)) && hyphen >= 2 && text[hyphen - 2] == '-' && letter_at(text, hyphen.checked_sub(1));
    let letters_after = letter_at(text, Some(hyphen + 1))
        && (letter_at(text, Some(hyphen + 2)) || (text.get(hyphen + 2) == Some(&'-') && letter_at(text, Some(hyphen + 3))));
    (two_letters_before || letter_hyphen_letter_before) && letters_after
}

fn dash_run_before_word(text: &[char], start: usize) -> Option<usize> {
    let mut end = start;
    while text.get(end) == Some(&'-') {
        end += 1;
    }
    (end - start >= 2 && text.get(end).is_some_and(|c| is_word(*c))).then_some(end)
}

fn split_into_chunks(text: &[char]) -> Vec<Vec<char>> {
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let end = if is_space(text[start]) {
            start + text[start..].iter().take_while(|c| is_space(**c)).count()
        } else if let Some(end) = (start > 0 && is_word_punctuation(text[start - 1])).then(|| dash_run_before_word(text, start)).flatten() {
            end
        } else {
            word_end(text, start)
        };
        chunks.push(text[start..end].to_vec());
        start = end;
    }
    chunks
}

fn word_end(text: &[char], start: usize) -> usize {
    let mut end = start + 1;
    loop {
        match text.get(end) {
            None => return end,
            Some(c) if is_space(*c) => return end,
            Some('-') if breaks_after_hyphen(text, end) => return end + 1,
            Some('-') if is_word_punctuation(text[end - 1]) && dash_run_before_word(text, end).is_some() => return end,
            Some(_) => end += 1,
        }
    }
}
