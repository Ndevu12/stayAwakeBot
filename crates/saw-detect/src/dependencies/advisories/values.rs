//! Python's rules for the JSON values the database holds: iterating one, testing it, and writing it
//! as `str` and `repr` write it, without recursion however deeply it nests.

use saw_utils::characters::{is_space, upper};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::text_forms::quoted_code_points;

use super::raised::Raised;

/// Iterate a value as Python's `for` does: a list's items, a mapping's keys, a string's characters.
/// Takes the value. Returns the items, or the TypeError of a value that cannot be iterated.
pub fn items(value: &Value) -> Result<Vec<Value>, Raised> {
    match value {
        Value::List(items) => Ok(items.iter().collect()),
        Value::Map(entries) => Ok(entries.iter().map(|(key, _)| key).collect()),
        Value::Text(text) => Ok(text.chars().map(|ch| Value::Text(ch.to_string())).collect()),
        Value::TextWithSurrogates(points) => {
            Ok(points.iter().map(|point| Value::text(from_code_points(vec![*point]))).collect())
        }
        other => Err(Raised::not_iterable(other)),
    }
}

/// Iterate a field as Python's `for x in (field or [])` does. Takes the field, None when absent.
/// Returns the items, none for an absent or false field, or the TypeError of iterating it.
pub fn items_unless_false(field: Option<Value>) -> Result<Vec<Value>, Raised> {
    match field {
        Some(value) if value.is_truthy() => items(&value),
        _ => Ok(Vec::new()),
    }
}

/// Read the mapping a field holds the way `field or {}` reads it: None for an absent or false field,
/// the AttributeError of reading a value that is not a mapping.
pub fn mapping_or_none(field: Option<Value>) -> Result<Option<Value>, Raised> {
    match field {
        Some(value) if value.is_truthy() && !is_mapping(&value) => Err(Raised::no_get(&value)),
        Some(value) if value.is_truthy() => Ok(Some(value)),
        _ => Ok(None),
    }
}

/// Tell whether a value is a mapping. Takes the value. Returns the answer.
pub fn is_mapping(value: &Value) -> bool {
    matches!(value, Value::Map(_))
}

/// Tell whether a value is the given text. Takes the value and the text. Returns the answer.
pub fn is_text(value: &Value, text: &str) -> bool {
    value.as_text() == Some(text)
}

/// Write a value as Python's `str` writes it. Takes the value. Returns the text.
pub fn text_of(value: &Value) -> SurrogateText {
    match value.to_surrogate_text() {
        Some(text) => text,
        None => SurrogateText::Text(repr(value)),
    }
}

/// Write a field as Python's `str(mapping.get(key, ""))` writes it. Takes the field, None when
/// absent. Returns the text, empty for an absent field.
pub fn text_of_field(field: Option<Value>) -> SurrogateText {
    field.map_or_else(|| SurrogateText::Text(String::new()), |value| text_of(&value))
}

enum Piece {
    Value(Value),
    Written(&'static str),
}

/// Write a value as Python's `repr` writes it, one nesting level at a time. Takes the value.
/// Returns the text.
pub fn repr(value: &Value) -> String {
    let mut written = String::new();
    let mut pending = vec![Piece::Value(value.clone())];
    while let Some(piece) = pending.pop() {
        match piece {
            Piece::Written(text) => written.push_str(text),
            Piece::Value(Value::List(items)) => {
                written.push('[');
                pending.push(Piece::Written("]"));
                let items: Vec<Value> = items.iter().collect();
                for (index, item) in items.into_iter().enumerate().rev() {
                    pending.push(Piece::Value(item));
                    if index > 0 {
                        pending.push(Piece::Written(", "));
                    }
                }
            }
            Piece::Value(Value::Map(entries)) => {
                written.push('{');
                pending.push(Piece::Written("}"));
                let entries: Vec<(Value, Value)> = entries.iter().collect();
                for (index, (key, item)) in entries.into_iter().enumerate().rev() {
                    pending.extend([Piece::Value(item), Piece::Written(": "), Piece::Value(key)]);
                    if index > 0 {
                        pending.push(Piece::Written(", "));
                    }
                }
            }
            Piece::Value(other) => written.push_str(&other.repr_text()),
        }
    }
    written
}

/// Write text as Python's `repr` writes a string. Takes the text. Returns the quoted text.
pub fn repr_of_text(text: &SurrogateText) -> String {
    quoted_code_points(&text.code_points())
}

/// Build text from code points, as Rust text when it holds no lone surrogate. Takes the code
/// points. Returns the text.
pub fn from_code_points(points: Vec<u32>) -> SurrogateText {
    match points.iter().map(|point| char::from_u32(*point)).collect::<Option<String>>() {
        Some(text) => SurrogateText::Text(text),
        None => SurrogateText::CodePoints(points),
    }
}

/// Strip white space from both ends as `str.strip` does. Takes the text. Returns it stripped.
pub fn stripped(text: &SurrogateText) -> SurrogateText {
    let is_space_point = |point: &u32| char::from_u32(*point).is_some_and(is_space);
    match text {
        SurrogateText::Text(text) => SurrogateText::Text(text.trim_matches(is_space).to_string()),
        SurrogateText::CodePoints(points) => {
            let start = points.iter().position(|point| !is_space_point(point)).unwrap_or(points.len());
            let end = points.iter().rposition(|point| !is_space_point(point)).map_or(start, |last| last + 1);
            from_code_points(points[start..end].to_vec())
        }
    }
}

/// Write text in capitals as `str.upper` does. Takes the text. Returns it in capitals.
pub fn in_capitals(text: &SurrogateText) -> SurrogateText {
    match text {
        SurrogateText::Text(text) => SurrogateText::Text(upper(text)),
        SurrogateText::CodePoints(points) => {
            let mut capitals = Vec::with_capacity(points.len());
            for point in points {
                match char::from_u32(*point) {
                    Some(ch) => capitals.extend(upper(&ch.to_string()).chars().map(u32::from)),
                    None => capitals.push(*point),
                }
            }
            from_code_points(capitals)
        }
    }
}

/// Tell whether text starts with a prefix, as `str.startswith` does. Takes the text and the prefix.
/// Returns the answer.
pub fn starts_with(text: &SurrogateText, prefix: &str) -> bool {
    match text {
        SurrogateText::Text(text) => text.starts_with(prefix),
        SurrogateText::CodePoints(points) => points.iter().copied().take(prefix.chars().count()).eq(prefix.chars().map(u32::from)),
    }
}

/// Tell whether text is empty. Takes the text. Returns the answer.
pub fn is_empty_text(text: &SurrogateText) -> bool {
    match text {
        SurrogateText::Text(text) => text.is_empty(),
        SurrogateText::CodePoints(points) => points.is_empty(),
    }
}

/// Write text as Python prints it to the error stream, each lone surrogate as a backslash escape.
/// Takes the text. Returns what is printed.
pub fn shown(text: &SurrogateText) -> String {
    match text {
        SurrogateText::Text(text) => text.clone(),
        SurrogateText::CodePoints(points) => points
            .iter()
            .map(|point| char::from_u32(*point).map_or_else(|| format!("\\u{point:04x}"), String::from))
            .collect(),
    }
}
