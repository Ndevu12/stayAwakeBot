//! Removes members from the outermost object of JSON-with-comments text, each with the comma that
//! joined it, every other byte kept.

use crate::characters::is_space;
use crate::jsonc::code_only;
use crate::jsonc::editing::{Edit, literal_at};
use crate::patterns::{Pattern, PatternError, escape};

/// The text as characters beside its comment-free twin, each comment character a space.
struct Blanked {
    text: Vec<char>,
    code: Vec<char>,
    char_at_byte: Vec<usize>,
}

impl Blanked {
    fn new(text: &str, code: &str) -> Blanked {
        let mut blanked = Blanked { text: Vec::new(), code: Vec::new(), char_at_byte: vec![0; text.len() + 1] };
        for (at, ch) in text.char_indices() {
            let same = code.as_bytes().get(at..at + ch.len_utf8()) == Some(ch.encode_utf8(&mut [0; 4]).as_bytes());
            blanked.char_at_byte[at] = blanked.text.len();
            blanked.text.push(ch);
            blanked.code.push(if same { ch } else { ' ' });
        }
        blanked.char_at_byte[text.len()] = blanked.text.len();
        blanked
    }
}

/// Take out every top-level member at a key holding a literal, None when the key is not there at the top level.
pub fn remove_key(text: &str, key: &str) -> Result<Option<(String, Edit)>, PatternError> {
    let code = code_only(text);
    let blanked = Blanked::new(text, &code);
    let found = literal_at(key)?.find_all(&code)?;
    let tops = at_top_level(&blanked.code, found.iter().map(|it| blanked.char_at_byte[it.start()]));
    let mut spans = Vec::new();
    let mut last = String::new();
    for one in &found {
        let start = blanked.char_at_byte[one.start()];
        if tops.contains(&start) {
            let (_, end) = one.group_span(2).unwrap_or((one.end(), one.end()));
            spans.push((start, blanked.char_at_byte[end]));
            last = one.group(2).unwrap_or_default().to_string();
        }
    }
    if spans.is_empty() {
        return Ok(None);
    }
    Ok(Some((cut(&blanked, spans), Edit { key: key.into(), value: String::new(), was: Some(last) })))
}

/// Take out every top-level member at a key holding an object or a list, None when the key is not
/// there at the top level or one of its values does not close.
pub fn remove_member(text: &str, key: &str) -> Result<Option<(String, Edit)>, PatternError> {
    let code = code_only(text);
    let blanked = Blanked::new(text, &code);
    let found = Pattern::new(&format!(r#""{}"\s*:\s*[\[{{]"#, escape(key)))?.find_all(&code)?;
    let tops = at_top_level(&blanked.code, found.iter().map(|it| blanked.char_at_byte[it.start()]));
    let mut spans = Vec::new();
    for one in &found {
        let start = blanked.char_at_byte[one.start()];
        if !tops.contains(&start) {
            continue;
        }
        let Some(close) = closing(&blanked.code, blanked.char_at_byte[one.end()] - 1) else { return Ok(None) };
        spans.push((start, close + 1));
    }
    if spans.is_empty() {
        return Ok(None);
    }
    Ok(Some((cut(&blanked, spans), Edit { key: key.into(), value: String::new(), was: Some(String::new()) })))
}

/// The positions that lie directly inside the outermost object, found in one pass.
fn at_top_level(code: &[char], starts: impl Iterator<Item = usize>) -> Vec<usize> {
    let mut starts: Vec<usize> = starts.collect();
    starts.sort_unstable();
    starts.dedup();
    let (mut found, mut depth, mut at, mut in_string) = (Vec::new(), 0i64, 0usize, false);
    for position in starts {
        while at < position {
            let ch = code[at];
            if in_string {
                if ch == '\\' {
                    at += 1;
                } else if ch == '"' {
                    in_string = false;
                }
            } else if ch == '"' {
                in_string = true;
            } else if matches!(ch, '[' | '{') {
                depth += 1;
            } else if matches!(ch, ']' | '}') {
                depth -= 1;
            }
            at += 1;
        }
        if depth == 1 && !in_string {
            found.push(position);
        }
    }
    found
}

/// The position of the bracket closing the one at `start`, None when it never closes.
fn closing(code: &[char], start: usize) -> Option<usize> {
    let (mut depth, mut index, mut in_string) = (0i64, start, false);
    while index < code.len() {
        let ch = code[index];
        if in_string {
            if ch == '\\' {
                index += 1;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        } else if matches!(ch, '[' | '{') {
            depth += 1;
        } else if matches!(ch, ']' | '}') {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
        index += 1;
    }
    None
}

/// The text after a position as character pairs, its front last.
struct Rest(Vec<(char, char)>);

impl Rest {
    fn push(&mut self, blanked: &Blanked, from: usize, to: usize) {
        self.0.extend((from..to).rev().map(|at| (blanked.text[at], blanked.code[at])));
    }

    fn leading_space(&self) -> (usize, Option<char>) {
        let count = self.0.iter().rev().take_while(|(_, code)| is_space(*code)).count();
        (count, self.0.len().checked_sub(count + 1).map(|at| self.0[at].1))
    }

    fn take(&mut self, count: usize) -> Vec<(char, char)> {
        let mut taken = self.0.split_off(self.0.len() - count.min(self.0.len()));
        taken.reverse();
        taken
    }
}

/// The text with each span and the comma that joined it removed, a comment beside a span kept.
fn cut(blanked: &Blanked, mut spans: Vec<(usize, usize)>) -> String {
    spans.sort_unstable_by(|left, right| right.cmp(left));
    let (mut rest, mut kept_to) = (Rest(Vec::new()), blanked.text.len());
    for (start, end) in spans {
        rest.push(blanked, end, kept_to);
        let (spaces, following) = rest.leading_space();
        if following == Some(',') {
            let between = rest.take(spaces);
            rest.take(1);
            if between.iter().any(|(text, _)| !is_space(*text)) {
                rest.0.extend(between.into_iter().rev());
            } else {
                while rest.0.last().is_some_and(|(text, _)| matches!(text, ' ' | '\t')) {
                    rest.0.pop();
                }
            }
            kept_to = start;
            continue;
        }
        let mut before = start;
        while before > 0 && is_space(blanked.code[before - 1]) {
            before -= 1;
        }
        if before > 0 && blanked.code[before - 1] == ',' {
            let comma = before - 1;
            if blanked.text[before..start].iter().any(|ch| !is_space(*ch)) {
                rest.push(blanked, comma + 1, start);
            }
            kept_to = comma;
            continue;
        }
        kept_to = start;
    }
    blanked.text[..kept_to].iter().chain(rest.0.iter().rev().map(|(text, _)| text)).collect()
}
