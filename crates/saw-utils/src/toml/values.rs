//! Reads a TOML value: a string, a boolean, an array, an inline table, a date or time, or a number.

use crate::data_value::Value;
use crate::text_forms::quoted_text;

use super::flags::{FROZEN, Flags};
use super::reader::{Parsed, Reader, SPACES};
use super::statements::walk_refused;
use super::tables::{Item, Table};

impl Reader<'_> {
    /// Read a value. Takes its position. Returns the position after it and the value.
    pub fn value(&self, position: usize) -> Parsed<(usize, Item)> {
        let _frame = self.enter()?;
        match self.at(position) {
            Some('[') => self.array(position),
            Some('{') => self.inline_table(position),
            _ => self.value_holding_no_other(position),
        }
    }

    /// Read a value that holds no other: a string, a boolean, a date or time, or a number, kept
    /// apart from the reading of arrays and tables so that each level of nesting takes little stack.
    /// Takes its position. Returns the position after it and the value.
    #[inline(never)]
    fn value_holding_no_other(&self, position: usize) -> Parsed<(usize, Item)> {
        match self.at(position) {
            Some('"') if self.continues_with(position, "\"\"\"") => return self.multiline_string(position, false).map(text_item),
            Some('"') => return self.one_line_basic_string(position).map(text_item),
            Some('\'') if self.continues_with(position, "'''") => return self.multiline_string(position, true).map(text_item),
            Some('\'') => return self.literal_string(position).map(text_item),
            Some('t') if self.continues_with(position, "true") => return Ok((position + 4, Item::Scalar(Value::Bool(true)))),
            Some('f') if self.continues_with(position, "false") => return Ok((position + 5, Item::Scalar(Value::Bool(false)))),
            _ => {}
        }
        if let Some(found) = self.date_or_time(position)? {
            return Ok(found);
        }
        for word in ["inf", "nan", "-inf", "+inf", "-nan", "+nan"] {
            if self.source.get(position..position + word.len()) == Some(word) {
                let number = if word.ends_with("inf") { f64::INFINITY } else { f64::NAN };
                let number = if word.starts_with('-') { -number } else { number };
                return Ok((position + word.len(), Item::Scalar(Value::Float(number))));
            }
        }
        self.refused("Invalid value", position)
    }

    /// Read an array. Takes the position of its bracket. Returns the position after it and the
    /// array.
    fn array(&self, position: usize) -> Parsed<(usize, Item)> {
        let _frame = self.enter()?;
        let mut items = Vec::new();
        let mut position = self.skip_array_spacing(position + 1)?;
        if self.continues_with(position, "]") {
            return Ok((position + 1, Item::Array(items)));
        }
        loop {
            let (after, item) = self.value(position)?;
            items.push(item);
            position = self.skip_array_spacing(after)?;
            match self.at(position) {
                Some(']') => return Ok((position + 1, Item::Array(items))),
                Some(',') => {}
                _ => return self.refused("Unclosed array", position),
            }
            position = self.skip_array_spacing(position + 1)?;
            if self.continues_with(position, "]") {
                return Ok((position + 1, Item::Array(items)));
            }
        }
    }

    /// Read an inline table. Takes the position of its brace. Returns the position after it and
    /// the table.
    fn inline_table(&self, position: usize) -> Parsed<(usize, Item)> {
        let _frame = self.enter()?;
        self.call_leaf()?;
        let mut table = Table::default();
        self.call_leaf()?;
        let mut flags = Flags::default();
        let mut position = self.skip(position + 1, SPACES)?;
        if self.continues_with(position, "}") {
            return Ok((position + 1, Item::Table(table)));
        }
        loop {
            let (after, key, value) = self.key_value_pair(position)?;
            let frozen = self.place_in_inline_table(&mut table, &flags, &key, value, after)?;
            position = self.skip(after, SPACES)?;
            match self.at(position) {
                Some('}') => return Ok((position + 1, Item::Table(table))),
                Some(',') => {}
                _ => return self.refused("Unclosed inline table", position),
            }
            if frozen {
                self.call_leaf()?;
                flags.set(&key, FROZEN, true);
            }
            position = self.skip(position + 1, SPACES)?;
        }
    }

    /// Put one key and its value in an inline table, refusing a frozen or repeated key as tomllib
    /// does; kept apart from the reading of the table so that each level of nesting takes little
    /// stack. Takes the table, its marks, the key, the value and the position after it. Returns
    /// whether the value is a table or an array, which freezes the key.
    #[inline(never)]
    fn place_in_inline_table(&self, table: &mut Table, flags: &Flags, key: &[String], value: Item, position: usize) -> Parsed<bool> {
        let (stem, parents) = key.split_last().expect("a key has a part");
        self.call_leaf()?;
        if flags.is(key, FROZEN) {
            return self.refused(&format!("Cannot mutate immutable namespace {}", super::reader::key_text(key)), position);
        }
        self.call_leaf()?;
        let nest = match table.nest(parents, false) {
            Ok(nest) => nest,
            Err(error) => return walk_refused(self, error, "Cannot overwrite a value", position),
        };
        if nest.contains(stem) {
            return self.refused(&format!("Duplicate inline table key {}", quoted_text(stem)), position);
        }
        let frozen = value.is_collection();
        nest.insert(stem.clone(), value);
        Ok(frozen)
    }
}

/// Wrap a string read as a value. Takes the position after it and its text. Returns the item.
fn text_item((position, text): (usize, String)) -> (usize, Item) {
    (position, Item::Scalar(Value::Text(text)))
}
