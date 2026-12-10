//! The tables a read builds, in the order their keys came, and the walks tomllib takes through them.

use std::collections::HashMap;

use crate::data_value::Value;

/// A value as it is built: a table, an array, or a value that holds neither.
pub enum Item {
    Table(Table),
    Array(Vec<Item>),
    Scalar(Value),
}

/// A table's entries in the order their keys came.
#[derive(Default)]
pub struct Table {
    positions: HashMap<String, usize>,
    entries: Vec<(String, Item)>,
}

/// Why a walk through the tables stopped, as the Python exception it raises.
pub enum WalkError {
    /// A key names a value that is not a table.
    NotATable,
    /// A key names an empty array where a table was wanted.
    EmptyArray,
}

impl Item {
    /// Tell whether the item is a Python `dict` or `list`. Returns the answer.
    pub fn is_collection(&self) -> bool {
        matches!(self, Item::Table(_) | Item::Array(_))
    }

    /// Build the value the read returns, walking the nesting with a list of its own rather than the
    /// stack, so that a deep document takes little stack. Returns it.
    pub fn into_value(self) -> Value {
        let mut open: Vec<Building> = Vec::new();
        let mut next = self;
        loop {
            let mut finished = match next {
                Item::Scalar(value) => value,
                Item::Table(mut table) => {
                    open.push(Building::Table { rest: std::mem::take(&mut table.entries).into_iter(), built: Vec::new(), key: String::new() });
                    match Building::next_child(&mut open) {
                        Some(child) => {
                            next = child;
                            continue;
                        }
                        None => Building::close(&mut open),
                    }
                }
                Item::Array(items) => {
                    open.push(Building::Array { rest: items.into_iter(), built: Vec::new() });
                    match Building::next_child(&mut open) {
                        Some(child) => {
                            next = child;
                            continue;
                        }
                        None => Building::close(&mut open),
                    }
                }
            };
            loop {
                let Some(parent) = open.last_mut() else { return finished };
                parent.attach(finished);
                match Building::next_child(&mut open) {
                    Some(child) => {
                        next = child;
                        break;
                    }
                    None => finished = Building::close(&mut open),
                }
            }
        }
    }
}

/// A table or array being turned into the value the read returns: what is left of it and what is
/// built.
enum Building {
    Table { rest: std::vec::IntoIter<(String, Item)>, built: Vec<(Value, Value)>, key: String },
    Array { rest: std::vec::IntoIter<Item>, built: Vec<Value> },
}

impl Building {
    /// Take the next item of the innermost open collection. Takes the open collections. Returns the
    /// item, or None when the collection is done.
    fn next_child(open: &mut [Building]) -> Option<Item> {
        match open.last_mut()? {
            Building::Table { rest, key, .. } => rest.next().map(|(name, item)| {
                *key = name;
                item
            }),
            Building::Array { rest, .. } => rest.next(),
        }
    }

    /// Add a finished value to the collection. Takes the value.
    fn attach(&mut self, value: Value) {
        match self {
            Building::Table { built, key, .. } => built.push((Value::Text(std::mem::take(key)), value)),
            Building::Array { built, .. } => built.push(value),
        }
    }

    /// Finish the innermost open collection. Takes the open collections. Returns its value.
    fn close(open: &mut Vec<Building>) -> Value {
        match open.pop() {
            Some(Building::Table { built, .. }) => Value::map(built),
            Some(Building::Array { built, .. }) => Value::list(built),
            None => Value::Null,
        }
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        let mut pending: Vec<Item> = std::mem::take(&mut self.entries).into_iter().map(|(_, item)| item).collect();
        while let Some(item) = pending.pop() {
            match item {
                Item::Table(mut table) => pending.extend(std::mem::take(&mut table.entries).into_iter().map(|(_, item)| item)),
                Item::Array(items) => pending.extend(items),
                Item::Scalar(_) => {}
            }
        }
    }
}

impl Table {
    /// Tell whether a key is in the table. Takes it. Returns the answer.
    pub fn contains(&self, key: &str) -> bool {
        self.positions.contains_key(key)
    }

    /// Add an entry whose key is not yet in the table. Takes the key and the value.
    pub fn insert(&mut self, key: String, item: Item) {
        self.positions.insert(key.clone(), self.entries.len());
        self.entries.push((key, item));
    }

    /// Read an entry's value to change it. Takes the key. Returns the value, None when absent.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Item> {
        let position = *self.positions.get(key)?;
        Some(&mut self.entries[position].1)
    }

    /// Build the value the read returns. Returns a mapping.
    pub fn into_value(self) -> Value {
        Item::Table(self).into_value()
    }

    /// Walk to the table a key names, creating each missing one, as tomllib's
    /// `get_or_create_nest` does. Takes the key and whether an array of tables stands for its last
    /// table. Returns the table, or why the walk stopped.
    pub fn nest(&mut self, key: &[String], through_arrays: bool) -> Result<&mut Table, WalkError> {
        let mut table = self;
        for part in key {
            if !table.contains(part) {
                table.insert(part.clone(), Item::Table(Table::default()));
            }
            let mut item = table.get_mut(part).ok_or(WalkError::NotATable)?;
            if through_arrays && let Item::Array(items) = item {
                item = items.last_mut().ok_or(WalkError::EmptyArray)?;
            }
            match item {
                Item::Table(inner) => table = inner,
                _ => return Err(WalkError::NotATable),
            }
        }
        Ok(table)
    }

    /// Add an empty table to the array of tables a key names, creating the array when missing, as
    /// tomllib's `append_nest_to_list` does. Takes the key. Returns nothing, or why the walk stopped.
    pub fn append_to_array(&mut self, key: &[String]) -> Result<(), WalkError> {
        let Some((stem, parents)) = key.split_last() else { return Ok(()) };
        let table = self.nest(parents, true)?;
        match table.get_mut(stem) {
            Some(Item::Array(items)) => items.push(Item::Table(Table::default())),
            Some(_) => return Err(WalkError::NotATable),
            None => table.insert(stem.clone(), Item::Array(vec![Item::Table(Table::default())])),
        }
        Ok(())
    }
}
