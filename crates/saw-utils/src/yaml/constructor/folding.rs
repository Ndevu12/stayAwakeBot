//! Builds a mapping from its pairs like a Python dict: a key equal to an earlier one keeps the
//! earlier key and its place, and takes the later value.

use std::collections::HashMap;
use std::rc::Rc;

use crate::numbers::UnboundedInt;

use crate::data_value::{Date, DateTime, Time, Value};

use super::super::nodes::{NodeId, NodeValue};
use super::super::scanner::Scanned;
use super::Constructor;
use super::merging::Item;

/// A key as Python's dict tells keys apart: numbers equal across bool, int and float, aware
/// times equal across offsets, and a NaN equal only to itself or to the loader's one `.nan`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum KeyIdentity {
    Null,
    Whole(UnboundedInt),
    Fraction(u64),
    Text(String),
    CodePoints(Rc<[u32]>),
    Bytes(Rc<[u8]>),
    Date(Date),
    NaiveDateTime(DateTime),
    AwareDateTime(i128),
    Time(Time),
    NotANumber(Option<NodeId>),
    Uid(u64),
}

/// Tell a key apart as Python's dict does. Takes the key and the node of a NaN that is not the
/// loader's one `.nan`. Returns its identity, or None for a key Python cannot hash.
fn key_identity(key: &Value, own_nan: Option<NodeId>) -> Option<KeyIdentity> {
    Some(match key {
        Value::Null => KeyIdentity::Null,
        Value::Bool(value) => KeyIdentity::Whole(UnboundedInt::from_i64(i64::from(*value))),
        Value::Integer(value) => KeyIdentity::Whole(UnboundedInt::from_i64(*value)),
        Value::UnboundedInteger(value) => KeyIdentity::Whole((**value).clone()),
        Value::Float(value) if value.is_nan() => KeyIdentity::NotANumber(own_nan),
        Value::Float(value) => UnboundedInt::from_whole_float(*value).map_or(KeyIdentity::Fraction(value.to_bits()), KeyIdentity::Whole),
        Value::Text(text) => KeyIdentity::Text(text.clone()),
        Value::TextWithSurrogates(points) => KeyIdentity::CodePoints(Rc::clone(points)),
        Value::Bytes(bytes) => KeyIdentity::Bytes(Rc::clone(bytes)),
        Value::Date(date) => KeyIdentity::Date(*date),
        Value::DateTime(moment) => moment.utc_microseconds().map_or(KeyIdentity::NaiveDateTime(*moment), KeyIdentity::AwareDateTime),
        Value::Time(time) => KeyIdentity::Time(*time),
        Value::Uid(number) => KeyIdentity::Uid(*number),
        Value::List(_) | Value::Map(_) | Value::Set(_) | Value::Pair(_) => return None,
    })
}

/// The entries of a mapping as they are built, in the order their keys first came.
#[derive(Default)]
pub struct Fold {
    entries: Vec<(KeyIdentity, Value, Value)>,
    positions: HashMap<KeyIdentity, usize>,
}

impl Fold {
    fn insert(&mut self, identity: KeyIdentity, key: Value, value: Value) {
        match self.positions.get(&identity) {
            Some(position) => self.entries[*position].2 = value,
            None => {
                self.positions.insert(identity.clone(), self.entries.len());
                self.entries.push((identity, key, value));
            }
        }
    }

    fn update(&mut self, other: &Fold) {
        for (identity, key, value) in &other.entries {
            self.insert(identity.clone(), key.clone(), value.clone());
        }
    }

    /// Return the entries in order. Returns the keys and values.
    pub fn entries(&self) -> Vec<(Value, Value)> {
        self.entries.iter().map(|(_, key, value)| (key.clone(), value.clone())).collect()
    }
}

impl Constructor<'_> {
    /// Build a mapping from a node after applying its merge keys. Takes the node. Returns the entries.
    pub(super) fn construct_mapping(&mut self, node: NodeId) -> Scanned<Rc<Fold>> {
        if !matches!(self.nodes[node].value, NodeValue::Mapping(_)) {
            return Err(self.expected(node, "expected a mapping node, but found"));
        }
        self.flatten(node, 0)?;
        let items = self.list_of(node).borrow().items();
        let mut fold = Fold::default();
        self.fold_items(&items, node, &mut fold)?;
        Ok(Rc::new(fold))
    }

    /// Add pairs to a mapping in order, a run already built added from what it built. Takes the
    /// pairs, the mapping node and the entries built before.
    fn fold_items(&mut self, items: &[Item], mapping: NodeId, fold: &mut Fold) -> Scanned<()> {
        for item in items {
            match item {
                Item::Pair(key_node, value_node) => {
                    let key = self.construct_object(*key_node)?;
                    let own_nan = (!self.shared_nan.contains(key_node)).then_some(*key_node);
                    let Some(identity) = key_identity(&key, own_nan) else {
                        let (start, key_start) = (self.nodes[mapping].start, self.nodes[*key_node].start);
                        return Err(self.error(Some("while constructing a mapping"), Some(start), "found unhashable key", key_start));
                    };
                    let value = self.construct_object(*value_node)?;
                    fold.insert(identity, key, value);
                }
                Item::Run(run, _) => {
                    let address = Rc::as_ptr(run).cast::<Item>() as usize;
                    let built = match self.folds.get(&address) {
                        Some((_, built)) => Rc::clone(built),
                        None => {
                            let mut built = Fold::default();
                            self.fold_items(run, mapping, &mut built)?;
                            let built = Rc::new(built);
                            self.folds.insert(address, (Rc::clone(run), Rc::clone(&built)));
                            built
                        }
                    };
                    fold.update(&built);
                }
            }
        }
        Ok(())
    }
}
