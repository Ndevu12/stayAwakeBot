//! Builds null, bool, int, float, binary and str values from scalars as main's SafeConstructor does.

use std::collections::HashSet;
use std::rc::Rc;

use crate::encodings::ascii::encode_error_text;
use crate::encodings::standard_base64::decode_base64;
use crate::numbers::{UnboundedInt, float_from_text, int_from_text};

use crate::data_value::Value;
use crate::text_forms::quoted_text;

use super::super::error::YamlError;
use super::super::nodes::{NodeId, NodeValue};
use super::super::scanner::Scanned;
use crate::encodings::surrogate_text::{SurrogateText, replacing_surrogates};
use super::{Constructor, MAX_VALUE_CHAIN, VALUE_TAG};
use crate::read_error::ReadErrorKind;

fn index_error() -> YamlError {
    YamlError::raised(ReadErrorKind::IndexError, "string index out of range".to_string())
}

/// Read an int as Python's `int` does. Takes the text and the base. Returns the int.
fn int_value(text: &str, base: u32) -> Scanned<UnboundedInt> {
    int_from_text(text, base).map_err(|error| YamlError::raised(ReadErrorKind::ValueError, error.message(text)))
}

/// Read a float as Python's `float` does. Takes the text. Returns the float.
fn float_value(text: &str) -> Scanned<f64> {
    float_from_text(text).map_err(|error| YamlError::raised(ReadErrorKind::ValueError, error.message(text)))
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
    pub(super) fn scalar_text(&mut self, node: NodeId) -> Scanned<SurrogateText> {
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
            SurrogateText::Text(text) => text,
            SurrogateText::CodePoints(points) => replacing_surrogates(&points),
        })
    }

    pub(super) fn construct_str(&mut self, node: NodeId) -> Scanned<Value> {
        Ok(Value::text(self.scalar_text(node)?))
    }

    pub(super) fn construct_bool(&mut self, node: NodeId) -> Scanned<Value> {
        let lowered = self.scalar_string(node)?.to_lowercase();
        match lowered.as_str() {
            "yes" | "true" | "on" => Ok(Value::Bool(true)),
            "no" | "false" | "off" => Ok(Value::Bool(false)),
            _ => Err(YamlError::raised(ReadErrorKind::KeyError, quoted_text(&lowered))),
        }
    }

    pub(super) fn construct_int(&mut self, node: NodeId) -> Scanned<Value> {
        let value = self.scalar_string(node)?.replace('_', "");
        let (negative, rest) = signed(&value)?;
        let number = if rest == "0" {
            return Ok(Value::Integer(0));
        } else if let Some(digits) = rest.strip_prefix("0b") {
            int_value(digits, 2)?
        } else if let Some(digits) = rest.strip_prefix("0x") {
            int_value(digits, 16)?
        } else if rest.chars().next().ok_or_else(index_error)? == '0' {
            int_value(rest, 8)?
        } else if rest.contains(':') {
            let digits = rest.split(':').map(|part| int_value(part, 10)).collect::<Scanned<Vec<_>>>()?;
            digits.iter().fold(UnboundedInt::default(), |total, digit| total.times_small_plus(60, 0).plus(digit))
        } else {
            int_value(rest, 10)?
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
            let mut digits = rest.split(':').map(float_value).collect::<Scanned<Vec<_>>>()?;
            digits.reverse();
            let (mut total, mut base) = (0.0, UnboundedInt::from_i64(1));
            for digit in digits {
                let factor = base.to_f64().ok_or_else(|| YamlError::raised(ReadErrorKind::OverflowError, "int too large to convert to float".to_string()))?;
                total += digit * factor;
                base = base.times_small_plus(60, 0);
            }
            sign * total
        } else {
            sign * float_value(rest)?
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
