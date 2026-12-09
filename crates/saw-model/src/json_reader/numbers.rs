//! Reads a JSON number as main's JSON scanner does: the longest number the grammar allows, read
//! by Python's `int` or `float`.

use crate::data_value::{Value, python_text_repr};
use crate::python_text::exception::PythonException;
use crate::python_text::numbers::{float_from_text, int_from_text};

use super::JsonError;
use super::parser::Failure;

fn is_digit(points: &[u32], at: usize) -> bool {
    points.get(at).is_some_and(|point| (0x30..=0x39).contains(point))
}

/// Read the number that starts at a position. Takes the code points and the position. Returns
/// the value and the position after it, or the failure: no number there, or Python's error.
pub fn match_number(points: &[u32], start: usize) -> Result<(Value, usize), Failure> {
    let last = points.len().wrapping_sub(1);
    let mut at = start;
    if points.get(at) == Some(&0x2d) {
        at += 1;
        if at > last || at >= points.len() {
            return Err(Failure::Stop(start));
        }
    }
    match points.get(at) {
        Some(0x31..=0x39) => {
            at += 1;
            while is_digit(points, at) {
                at += 1;
            }
        }
        Some(0x30) => at += 1,
        _ => return Err(Failure::Stop(start)),
    }
    let mut is_float = false;
    if at < last && points[at] == 0x2e && is_digit(points, at + 1) {
        is_float = true;
        at += 2;
        while is_digit(points, at) {
            at += 1;
        }
    }
    if at < last && (points[at] == 0x65 || points[at] == 0x45) {
        let exponent_start = at;
        at += 1;
        if at < last && (points[at] == 0x2d || points[at] == 0x2b) {
            at += 1;
        }
        while is_digit(points, at) {
            at += 1;
        }
        if is_digit(points, at - 1) {
            is_float = true;
        } else {
            at = exponent_start;
        }
    }
    let text: String = points[start..at].iter().filter_map(|point| char::from_u32(*point)).collect();
    let raised = |text: String| Failure::Raised(JsonError::raised(PythonException::ValueError, text));
    let value = if is_float {
        Value::Float(float_from_text(&text).map_err(|error| raised(error.python_text(&text, python_text_repr)))?)
    } else {
        Value::integer(int_from_text(&text, 10).map_err(|error| raised(error.python_text(&text, python_text_repr)))?)
    };
    Ok((value, at))
}
