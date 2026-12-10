//! Python's `str` operations the dependency audit applies to names, versions and ecosystems read
//! from JSON, YAML and TOML, which may hold lone surrogates.

use saw_utils::characters::{is_digit, is_space, lowercase_text};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Turn text into code points. Takes it. Returns them.
fn points(text: &str) -> Vec<u32> {
    text.chars().map(u32::from).collect()
}

/// Build text from code points. Takes them. Returns the text, held as Rust text when it can be.
pub fn from_points(points: &[u32]) -> SurrogateText {
    match points.iter().map(|point| char::from_u32(*point)).collect::<Option<String>>() {
        Some(text) => SurrogateText::Text(text),
        None => SurrogateText::CodePoints(points.to_vec()),
    }
}

fn space(point: &u32) -> bool {
    char::from_u32(*point).is_some_and(is_space)
}

/// Tell whether text is not empty, as Python's truth test of a `str` answers. Takes the text. Returns
/// the answer.
pub fn is_filled(text: &SurrogateText) -> bool {
    match text {
        SurrogateText::Text(text) => !text.is_empty(),
        SurrogateText::CodePoints(points) => !points.is_empty(),
    }
}

/// Tell whether text holds a piece, as Python's `in` answers. Takes the text and the piece. Returns the
/// answer.
pub fn holds(text: &SurrogateText, piece: &str) -> bool {
    match text {
        SurrogateText::Text(text) => text.contains(piece),
        SurrogateText::CodePoints(held) => {
            let piece = points(piece);
            piece.is_empty() || held.windows(piece.len()).any(|window| window == piece.as_slice())
        }
    }
}

/// Cut text after the last place a piece occurs, as `text.rsplit(piece, 1)[-1]` does. Takes the
/// text and the piece. Returns what follows the piece, or the whole text when it does not occur.
pub fn after_last(text: &SurrogateText, piece: &str) -> SurrogateText {
    match text {
        SurrogateText::Text(text) => SurrogateText::Text(text.rsplit(piece).next().unwrap_or_default().to_string()),
        SurrogateText::CodePoints(held) => {
            let piece = points(piece);
            let found = (0..=held.len().saturating_sub(piece.len())).rev().find(|at| held[*at..].starts_with(&piece));
            from_points(found.map_or(held.as_slice(), |at| &held[at + piece.len()..]))
        }
    }
}

/// Cut text before the first place a character occurs, as `text.split(mark, 1)[0]` does. Takes the
/// text and the character. Returns what precedes it, or the whole text when it does not occur.
pub fn before_first(text: &SurrogateText, mark: char) -> SurrogateText {
    match text {
        SurrogateText::Text(text) => SurrogateText::Text(text.split(mark).next().unwrap_or_default().to_string()),
        SurrogateText::CodePoints(held) => from_points(held.split(|point| *point == u32::from(mark)).next().unwrap_or_default()),
    }
}

/// Strip characters from text's ends, as `str.strip`, `lstrip` and their kin do. Takes the text,
/// whether each end is stripped and which characters go. Returns the stripped text.
pub fn trimmed(text: &SurrogateText, start: bool, end: bool, goes: &dyn Fn(&u32) -> bool) -> SurrogateText {
    let held = match text {
        SurrogateText::Text(text) => points(text),
        SurrogateText::CodePoints(held) => held.clone(),
    };
    let first = if start { held.iter().position(|point| !goes(point)).unwrap_or(held.len()) } else { 0 };
    let last = if end { held.iter().rposition(|point| !goes(point)).map_or(first, |last| last + 1) } else { held.len() };
    from_points(&held[first..last.max(first)])
}

/// Strip white space from both ends of text, as `str.strip()` does. Takes the text. Returns it stripped.
pub fn stripped(text: &SurrogateText) -> SurrogateText {
    trimmed(text, true, true, &space)
}

/// Drop a leading `v` written before a digit, as `text[1:] if text[:1] == "v" and text[1:2].isdigit()`
/// does. Takes the text. Returns it without the `v`, or as it was.
pub fn without_v_before_digit(text: &SurrogateText) -> SurrogateText {
    let held = match text {
        SurrogateText::Text(text) => {
            let mut chars = text.chars();
            if chars.next() == Some('v') && chars.next().is_some_and(is_digit) {
                return SurrogateText::Text(text[1..].to_string());
            }
            return text_clone(text);
        }
        SurrogateText::CodePoints(held) => held,
    };
    let digit_next = held.get(1).and_then(|point| char::from_u32(*point)).is_some_and(is_digit);
    if held.first() == Some(&u32::from('v')) && digit_next { from_points(&held[1..]) } else { text.clone() }
}

fn text_clone(text: &str) -> SurrogateText {
    SurrogateText::Text(text.to_string())
}

/// Lower text as `str.lower` does, each lone surrogate kept. Takes the text. Returns it lowered.
pub fn lowered(text: &SurrogateText) -> SurrogateText {
    match text {
        SurrogateText::Text(text) => SurrogateText::Text(lowercase_text(text)),
        SurrogateText::CodePoints(held) => {
            let mut lowered = Vec::with_capacity(held.len());
            for run in held.split_inclusive(|point| char::from_u32(*point).is_none()) {
                let (characters, surrogate) = match run.split_last() {
                    Some((last, before)) if char::from_u32(*last).is_none() => (before, Some(*last)),
                    _ => (run, None),
                };
                let characters: String = characters.iter().filter_map(|point| char::from_u32(*point)).collect();
                lowered.extend(lowercase_text(&characters).chars().map(u32::from));
                lowered.extend(surrogate);
            }
            from_points(&lowered)
        }
    }
}
