//! Builds null, bool, int, float, binary and str values from scalars as main's SafeConstructor does.

use std::collections::HashSet;
use std::rc::Rc;

use saw_model::python_text::ascii::encode_error_text;
use saw_model::python_text::numbers::{UnboundedInt, float_from_text, int_from_text};

use saw_model::data_value::{Value, python_text_repr};

use super::super::error::YamlError;
use super::super::nodes::{NodeId, NodeValue};
use super::super::scanner::Scanned;
use super::super::text::ScalarText;
use super::{Constructor, MAX_VALUE_CHAIN, VALUE_TAG};
use saw_model::python_text::exception::PythonException;

fn index_error() -> YamlError {
    YamlError::python(PythonException::IndexError, "string index out of range".to_string())
}

/// Read an int as Python's `int` does. Takes the text and the base. Returns the int.
fn python_int(text: &str, base: u32) -> Scanned<UnboundedInt> {
    int_from_text(text, base).map_err(|error| YamlError::python(PythonException::ValueError, error.python_text(text, python_text_repr)))
}

/// Read a float as Python's `float` does. Takes the text. Returns the float.
fn python_float(text: &str) -> Scanned<f64> {
    float_from_text(text).map_err(|error| YamlError::python(PythonException::ValueError, error.python_text(text, python_text_repr)))
}

/// Split a sign from the start of a scalar as main's constructor does. Takes the text. Returns
/// whether it is negative and the rest, or the IndexError for empty text.
fn signed(value: &str) -> Scanned<(bool, &str)> {
    let first = value.chars().next().ok_or_else(index_error)?;
    Ok((first == '-', if first == '-' || first == '+' { &value[1..] } else { value }))
}

impl Constructor<'_> {
    /// Return the text of a scalar, or of the '=' key's value in a mapping. Takes the node.
    /// Returns the text.
    pub(super) fn scalar_text(&mut self, node: NodeId) -> Scanned<ScalarText> {
        let mut current = node;
        let mut followed = HashSet::new();
        loop {
            match &self.nodes[current].value {
                NodeValue::Scalar(text) => return Ok(text.clone()),
                NodeValue::Mapping(_) => {
                    let list = self.list_of(current);
                    let count = list.borrow().count();
                    let found = (0..count).filter_map(|index| list.borrow().element_at(index)).find(|(key, _)| self.tags[*key] == VALUE_TAG);
                    let Some((_, value)) = found else { return Err(self.expected(current, "expected a scalar node, but found")) };
                    if !followed.insert(current) || followed.len() > MAX_VALUE_CHAIN {
                        return Err(Self::too_deep());
                    }
                    current = value;
                }
                NodeValue::Sequence(_) => return Err(self.expected(current, "expected a scalar node, but found")),
            }
        }
    }

    /// Return the text of a scalar as Rust text, a lone surrogate written as U+FFFD. Takes the
    /// node. Returns the text.
    fn scalar_string(&mut self, node: NodeId) -> Scanned<String> {
        Ok(match self.scalar_text(node)? {
            ScalarText::Text(text) => text,
            ScalarText::CodePoints(points) => points.iter().map(|point| char::from_u32(*point).unwrap_or('\u{FFFD}')).collect(),
        })
    }

    pub(super) fn construct_str(&mut self, node: NodeId) -> Scanned<Value> {
        Ok(match self.scalar_text(node)? {
            ScalarText::Text(text) => Value::Text(text),
            ScalarText::CodePoints(points) => Value::TextWithSurrogates(points.into()),
        })
    }

    pub(super) fn construct_bool(&mut self, node: NodeId) -> Scanned<Value> {
        let lowered = self.scalar_string(node)?.to_lowercase();
        match lowered.as_str() {
            "yes" | "true" | "on" => Ok(Value::Bool(true)),
            "no" | "false" | "off" => Ok(Value::Bool(false)),
            _ => Err(YamlError::python(PythonException::KeyError, python_text_repr(&lowered))),
        }
    }

    pub(super) fn construct_int(&mut self, node: NodeId) -> Scanned<Value> {
        let value = self.scalar_string(node)?.replace('_', "");
        let (negative, rest) = signed(&value)?;
        let number = if rest == "0" {
            return Ok(Value::Integer(0));
        } else if let Some(digits) = rest.strip_prefix("0b") {
            python_int(digits, 2)?
        } else if let Some(digits) = rest.strip_prefix("0x") {
            python_int(digits, 16)?
        } else if rest.chars().next().ok_or_else(index_error)? == '0' {
            python_int(rest, 8)?
        } else if rest.contains(':') {
            let digits = rest.split(':').map(|part| python_int(part, 10)).collect::<Scanned<Vec<_>>>()?;
            digits.iter().fold(UnboundedInt::default(), |total, digit| total.times_small_plus(60, 0).plus(digit))
        } else {
            python_int(rest, 10)?
        };
        Ok(Value::integer(if negative { number.negated() } else { number }))
    }

    pub(super) fn construct_float(&mut self, node: NodeId) -> Scanned<Value> {
        let value = self.scalar_string(node)?.replace('_', "").to_lowercase();
        let (negative, rest) = signed(&value)?;
        let sign = if negative { -1.0 } else { 1.0 };
        let number = if rest == ".inf" {
            sign * f64::INFINITY
        } else if rest == ".nan" {
            self.shared_nan.insert(node);
            return Ok(Value::Float(f64::NAN));
        } else if rest.contains(':') {
            let mut digits = rest.split(':').map(python_float).collect::<Scanned<Vec<_>>>()?;
            digits.reverse();
            let (mut total, mut base) = (0.0, UnboundedInt::from_i64(1));
            for digit in digits {
                let factor = base.to_f64().ok_or_else(|| YamlError::python(PythonException::OverflowError, "int too large to convert to float".to_string()))?;
                total += digit * factor;
                base = base.times_small_plus(60, 0);
            }
            sign * total
        } else {
            sign * python_float(rest)?
        };
        Ok(Value::Float(number))
    }

    pub(super) fn construct_binary(&mut self, node: NodeId) -> Scanned<Value> {
        let points = self.scalar_text(node)?.code_points();
        let start = self.nodes[node].start;
        if let Some(reason) = encode_error_text(&points) {
            return Err(self.error(None, None, &format!("failed to convert base64 data into ascii: {reason}"), start));
        }
        let ascii: Vec<u8> = points.iter().map(|point| *point as u8).collect();
        match decode_base64(&ascii) {
            Ok(bytes) => Ok(Value::Bytes(Rc::from(bytes))),
            Err(reason) => Err(self.error(None, None, &format!("failed to decode base64 data: {reason}"), start)),
        }
    }
}

/// Decode base64 as Python 3.13's `base64.decodebytes` does: characters outside the alphabet
/// skipped, and the data ended at a full padding with no data after it. Takes the ASCII bytes.
/// Returns the data, or the binascii error's text.
fn decode_base64(ascii: &[u8]) -> Result<Vec<u8>, String> {
    let (mut data, mut quad_position, mut left, mut pads) = (Vec::new(), 0u32, 0u32, 0u32);
    let last_data = ascii.iter().rposition(|byte| byte.is_ascii_alphanumeric() || *byte == b'+' || *byte == b'/');
    for (index, byte) in ascii.iter().enumerate() {
        if *byte == b'=' {
            if quad_position >= 2 {
                pads += 1;
                if quad_position + pads >= 4 && last_data.is_none_or(|last| last < index) {
                    return Ok(data);
                }
            }
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        pads = 0;
        match quad_position {
            0 => left = value,
            1 => {
                data.push(((left << 2) | (value >> 4)) as u8);
                left = value & 0x0f;
            }
            2 => {
                data.push(((left << 4) | (value >> 2)) as u8);
                left = value & 0x03;
            }
            _ => {
                data.push(((left << 6) | value) as u8);
                left = 0;
            }
        }
        quad_position = (quad_position + 1) % 4;
    }
    match quad_position {
        0 => Ok(data),
        1 => Err(format!(
            "Invalid base64-encoded string: number of data characters ({}) cannot be 1 more than a multiple of 4",
            data.len() / 3 * 4 + 1
        )),
        _ => Err("Incorrect padding".to_string()),
    }
}
