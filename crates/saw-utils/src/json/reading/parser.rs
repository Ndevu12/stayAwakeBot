//! Reads JSON values as main's JSON scanner does, one nesting level at a time without recursion.

use std::collections::HashMap;
use std::rc::Rc;

use crate::data_value::Value;
use crate::read_error::ReadErrorKind;
use crate::encodings::surrogate_text::SurrogateText;

use super::numbers::match_number;
use super::strings::scan_string;
use super::JsonError;

/// Why no value was read: no value starts at the position, or Python raised an error.
pub enum Failure {
    Stop(usize),
    Raised(JsonError),
}

impl From<JsonError> for Failure {
    fn from(error: JsonError) -> Failure {
        Failure::Raised(error)
    }
}

/// A key of an object, told apart as Python's dict tells str keys apart.
#[derive(PartialEq, Eq, Hash)]
enum ObjectKey {
    Text(String),
    CodePoints(Rc<[u32]>),
}

/// An object or array being read.
enum Open {
    Array(Vec<Value>),
    Object { entries: Vec<(Value, Value)>, positions: HashMap<ObjectKey, usize>, key: Option<(ObjectKey, Value)> },
}

fn skip_whitespace(points: &[u32], mut at: usize) -> usize {
    while points.get(at).is_some_and(|point| matches!(point, 0x20 | 0x09 | 0x0a | 0x0d)) {
        at += 1;
    }
    at
}

fn is_at(points: &[u32], at: usize, wanted: u32) -> bool {
    points.get(at) == Some(&wanted)
}

/// Read a whole document. Takes its code points and the most arrays and objects one may hold
/// inside each other. Returns the value, or the error main raises.
pub fn document(points: &[u32], max_nesting: usize) -> Result<Value, JsonError> {
    let start = skip_whitespace(points, 0);
    let (value, end) = scan(points, start, max_nesting).map_err(|failure| match failure {
        Failure::Stop(at) => JsonError::decode("Expecting value", points, at),
        Failure::Raised(error) => error,
    })?;
    let end = skip_whitespace(points, end);
    if end != points.len() {
        return Err(JsonError::decode("Extra data", points, end));
    }
    Ok(value)
}

/// Read a key and its ':' delimiter. Takes the code points and where the key should start.
/// Returns the key and the position of its value.
fn read_key(points: &[u32], at: usize) -> Result<((ObjectKey, Value), usize), Failure> {
    if !is_at(points, at, 0x22) {
        return Err(JsonError::decode("Expecting property name enclosed in double quotes", points, at).into());
    }
    let (text, after) = scan_string(points, at + 1)?;
    let key = match text {
        SurrogateText::Text(text) => (ObjectKey::Text(text.clone()), Value::Text(text)),
        SurrogateText::CodePoints(points) => {
            let points: Rc<[u32]> = points.into();
            (ObjectKey::CodePoints(Rc::clone(&points)), Value::TextWithSurrogates(points))
        }
    };
    let colon = skip_whitespace(points, after);
    if !is_at(points, colon, 0x3a) {
        return Err(JsonError::decode("Expecting ':' delimiter", points, colon).into());
    }
    Ok((key, skip_whitespace(points, colon + 1)))
}

/// Read a string, constant or number. Takes the code points and the position. Returns the value
/// and the position after it.
fn scalar(points: &[u32], at: usize) -> Result<(Value, usize), Failure> {
    let spelled = |word: &str| points.len() > at + word.len() - 1 && word.chars().zip(&points[at..]).all(|(ch, point)| u32::from(ch) == *point);
    let found = match points.get(at) {
        None => return Err(Failure::Stop(at)),
        Some(0x22) => {
            let (text, after) = scan_string(points, at + 1)?;
            return Ok((Value::text(text), after));
        }
        Some(0x6e) if spelled("null") => Some((Value::Null, 4)),
        Some(0x74) if spelled("true") => Some((Value::Bool(true), 4)),
        Some(0x66) if spelled("false") => Some((Value::Bool(false), 5)),
        Some(0x4e) if spelled("NaN") => Some((Value::Float(f64::NAN), 3)),
        Some(0x49) if spelled("Infinity") => Some((Value::Float(f64::INFINITY), 8)),
        Some(0x2d) if spelled("-Infinity") => Some((Value::Float(f64::NEG_INFINITY), 9)),
        _ => None,
    };
    match found {
        Some((value, length)) => Ok((value, at + length)),
        None => match_number(points, at),
    }
}

/// Read the value at a position, objects and arrays included. Takes the code points and the
/// position. Returns the value and the position after it.
fn scan(points: &[u32], mut at: usize, max_nesting: usize) -> Result<(Value, usize), Failure> {
    let mut open: Vec<Open> = Vec::new();
    loop {
        let (mut value, mut next) = match points.get(at) {
            Some(0x7b | 0x5b) if open.len() >= max_nesting => {
                let kind = if points[at] == 0x7b { "object" } else { "array" };
                let text = format!("maximum recursion depth exceeded while decoding a JSON {kind} from a unicode string");
                return Err(JsonError::raised(ReadErrorKind::RecursionError, text).into());
            }
            Some(0x7b) => {
                let inside = skip_whitespace(points, at + 1);
                if is_at(points, inside, 0x7d) {
                    (Value::map(Vec::new()), inside + 1)
                } else {
                    let (key, value_at) = read_key(points, inside)?;
                    open.push(Open::Object { entries: Vec::new(), positions: HashMap::new(), key: Some(key) });
                    at = value_at;
                    continue;
                }
            }
            Some(0x5b) => {
                let inside = skip_whitespace(points, at + 1);
                if is_at(points, inside, 0x5d) {
                    (Value::list(Vec::new()), inside + 1)
                } else {
                    open.push(Open::Array(Vec::new()));
                    at = inside;
                    continue;
                }
            }
            _ => scalar(points, at)?,
        };
        loop {
            let Some(innermost) = open.last_mut() else { return Ok((value, next)) };
            let (closing, kind) = match innermost {
                Open::Array(items) => {
                    items.push(value);
                    (0x5d, "array")
                }
                Open::Object { entries, positions, key } => {
                    let Some((identity, key)) = key.take() else { return Err(Failure::Stop(next)) };
                    match positions.get(&identity) {
                        Some(position) => entries[*position].1 = value,
                        None => {
                            positions.insert(identity, entries.len());
                            entries.push((key, value));
                        }
                    }
                    (0x7d, "object")
                }
            };
            let after = skip_whitespace(points, next);
            if is_at(points, after, closing) {
                value = match open.pop() {
                    Some(Open::Array(items)) => Value::list(items),
                    Some(Open::Object { entries, .. }) => Value::map(entries),
                    None => Value::Null,
                };
                next = after + 1;
                continue;
            }
            if !is_at(points, after, 0x2c) {
                return Err(JsonError::decode("Expecting ',' delimiter", points, after).into());
            }
            at = skip_whitespace(points, after + 1);
            if is_at(points, at, closing) {
                return Err(JsonError::decode(&format!("Illegal trailing comma before end of {kind}"), points, after).into());
            }
            if let Some(Open::Object { key, .. }) = open.last_mut() {
                let (read, value_at) = read_key(points, at)?;
                *key = Some(read);
                at = value_at;
            }
            break;
        }
    }
}
