//! Gathers the entries of a binary property list's dictionary the way a Python dict takes them: a
//! key equal to an earlier one keeps the earlier key and its place and takes the later value. A
//! list or a dictionary is refused for a key.

use std::collections::HashMap;
use std::rc::Rc;

use crate::data_value::{DateTime, Value};
use crate::numbers::UnboundedInt;

/// A key as Python's dict tells keys apart: numbers equal across bool, int and float, and a NaN
/// equal only to itself, the object one reference names.
#[derive(PartialEq, Eq, Hash)]
enum KeyIdentity {
    Null,
    Whole(UnboundedInt),
    Fraction(u64),
    NotANumber(usize),
    Text(String),
    Bytes(Rc<[u8]>),
    Moment(DateTime),
    Uid(u64),
}

/// Tell a key apart as Python's dict does. Takes the key and the reference that named it. Returns
/// its identity, or None for a key Python cannot hash.
fn key_identity(key: &Value, reference: usize) -> Option<KeyIdentity> {
    Some(match key {
        Value::Null => KeyIdentity::Null,
        Value::Bool(value) => KeyIdentity::Whole(UnboundedInt::from_i64(i64::from(*value))),
        Value::Integer(value) => KeyIdentity::Whole(UnboundedInt::from_i64(*value)),
        Value::UnboundedInteger(value) => KeyIdentity::Whole((**value).clone()),
        Value::Float(value) if value.is_nan() => KeyIdentity::NotANumber(reference),
        Value::Float(value) => UnboundedInt::from_whole_float(*value).map_or(KeyIdentity::Fraction(value.to_bits()), KeyIdentity::Whole),
        Value::Text(text) => KeyIdentity::Text(text.clone()),
        Value::Bytes(bytes) => KeyIdentity::Bytes(Rc::clone(bytes)),
        Value::DateTime(moment) => KeyIdentity::Moment(*moment),
        Value::Uid(number) => KeyIdentity::Uid(*number),
        _ => return None,
    })
}

/// The entries of a dictionary as they are read, in the order their keys first came.
#[derive(Default)]
pub struct Entries {
    entries: Vec<(Value, Value)>,
    places: HashMap<KeyIdentity, usize>,
}

impl Entries {
    /// Add an entry. Takes the key, the reference that named it and the value. Returns None for a
    /// key Python cannot hash.
    pub fn insert(&mut self, key: Value, reference: usize, value: Value) -> Option<()> {
        let identity = key_identity(&key, reference)?;
        match self.places.get(&identity) {
            Some(place) => self.entries[*place].1 = value,
            None => {
                self.places.insert(identity, self.entries.len());
                self.entries.push((key, value));
            }
        }
        Some(())
    }

    /// Hand over the entries in order. Returns them.
    pub fn into_entries(self) -> Vec<(Value, Value)> {
        self.entries
    }
}
