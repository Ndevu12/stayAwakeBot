//! Wraps plain text as main's `render.wrap` does: Python's `textwrap` with long words and hyphenated
//! words never broken, so a long path keeps a line to itself whole.

use saw_utils::characters::is_space;

/// The characters `textwrap` splits on and writes as one space.
const WHITESPACE: [char; 6] = ['\t', '\n', '\u{b}', '\u{c}', '\r', ' '];
const TAB_STOP: usize = 8;
/// The fewest columns a line's text is given, whatever width is asked for.
const LEAST_ROOM: usize = 8;

/// Wrap plain text into lines. Colour the lines afterwards, never the text. Takes the text, the
/// width, the first line's indent and later lines' indent (None for the first's). Returns the lines,
/// none for empty text; a word longer than the width keeps a line of its own.
pub fn wrap(text: &str, width: usize, indent: usize, hanging: Option<usize>) -> Vec<String> {
    let hanging = hanging.unwrap_or(indent);
    let room = width.max(indent + LEAST_ROOM).max(hanging + LEAST_ROOM);
    let mut chunks = chunks(&munged(text));
    chunks.reverse();
    let mut lines: Vec<String> = Vec::new();
    while !chunks.is_empty() {
        let indent = if lines.is_empty() { indent } else { hanging };
        let line_room = room - indent;
        if !lines.is_empty() && chunks.last().is_some_and(|chunk| is_blank(chunk)) {
            chunks.pop();
        }
        let mut line: Vec<Vec<char>> = Vec::new();
        let mut length = 0;
        while let Some(chunk) = chunks.last() {
            if length + chunk.len() > line_room {
                break;
            }
            length += chunk.len();
            line.extend(chunks.pop());
        }
        if line.is_empty() && chunks.last().is_some_and(|chunk| chunk.len() > line_room) {
            line.extend(chunks.pop());
        }
        if line.last().is_some_and(|chunk| is_blank(chunk)) {
            line.pop();
        }
        if !line.is_empty() {
            lines.push(" ".repeat(indent) + &line.iter().flatten().collect::<String>());
        }
    }
    lines
}

/// Expand tabs to every eighth column and write each other `textwrap` space as one space.
fn munged(text: &str) -> Vec<char> {
    let mut out = Vec::new();
    let mut column = 0;
    for ch in text.chars() {
        match ch {
            '\t' => {
                let spaces = TAB_STOP - column % TAB_STOP;
                out.extend(std::iter::repeat_n(' ', spaces));
                column += spaces;
            }
            '\n' | '\r' => {
                out.push(' ');
                column = 0;
            }
            _ => {
                out.push(if WHITESPACE.contains(&ch) { ' ' } else { ch });
                column += 1;
            }
        }
    }
    out
}

/// Split text into runs of spaces and runs of anything else.
fn chunks(text: &[char]) -> Vec<Vec<char>> {
    let mut out: Vec<Vec<char>> = Vec::new();
    for ch in text {
        match out.last_mut() {
            Some(chunk) if (chunk[0] == ' ') == (*ch == ' ') => chunk.push(*ch),
            _ => out.push(vec![*ch]),
        }
    }
    out
}

/// Tell whether a chunk is all white space, as Python's `str.strip` reads it.
fn is_blank(chunk: &[char]) -> bool {
    chunk.iter().all(|ch| is_space(*ch))
}
