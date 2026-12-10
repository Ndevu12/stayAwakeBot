//! Reads a document one statement at a time: a key and its value, a table header, or an
//! array-of-tables header, as tomllib's `loads` does.

use crate::data_value::Value;
use crate::read_error::ReadErrorKind;

use super::flags::{EXPLICIT_NEST, FROZEN, Flags};
use super::reader::{BARE_KEY_CHARACTERS, Parsed, Reader, SPACES, key_text};
use super::tables::{Item, Table, WalkError};
use super::{MAX_KEY_PARTS, TomlError};

/// The tables read so far and the marks on their keys.
#[derive(Default)]
struct Output {
    data: Table,
    flags: Flags,
}

/// Name the error a walk through the tables raises past tomllib's handling of a KeyError. Takes
/// the reader, why the walk stopped and the position. Returns the error.
pub fn walk_refused<T>(from: &Reader, error: WalkError, message: &str, position: usize) -> Parsed<T> {
    match error {
        WalkError::NotATable => from.refused(message, position),
        WalkError::EmptyArray => Err(TomlError::Raised { exception: ReadErrorKind::IndexError, text: "list index out of range".to_string() }),
    }
}

impl Reader<'_> {
    /// Read the whole document. Returns its top table as a mapping, or why tomllib refuses it.
    pub fn document(&self) -> Parsed<Value> {
        let mut output = Output::default();
        let mut header: Vec<String> = Vec::new();
        let mut position = 0;
        loop {
            position = self.skip(position, SPACES)?;
            let Some(ch) = self.at(position) else { break };
            if ch == '\n' {
                position += 1;
                continue;
            }
            if ch.is_ascii() && (BARE_KEY_CHARACTERS.contains(&(ch as u8)) || ch == '"' || ch == '\'') {
                position = self.key_value_rule(position, &mut output, &header)?;
                position = self.skip(position, SPACES)?;
            } else if ch == '[' {
                self.call_leaf()?;
                output.flags.finalize_pending();
                (position, header) = if self.at(position + 1) == Some('[') { self.create_list_rule(position, &mut output)? } else { self.create_dict_rule(position, &mut output)? };
                position = self.skip(position, SPACES)?;
            } else if ch != '#' {
                return self.refused("Invalid statement", position);
            }
            position = self.skip_comment(position)?;
            let Some(ch) = self.at(position) else { break };
            if ch != '\n' {
                return self.refused("Expected newline or end of document after a statement", position);
            }
            position += 1;
        }
        Ok(output.data.into_value())
    }

    /// Read a `[table]` header. Takes the position of its bracket and the output. Returns the
    /// position after it and the table's key.
    fn create_dict_rule(&self, position: usize, output: &mut Output) -> Parsed<(usize, Vec<String>)> {
        let _frame = self.enter()?;
        let position = self.skip(position + 1, SPACES)?;
        let (position, key) = self.key(position)?;
        self.call_leaf()?;
        let declared = output.flags.is(&key, EXPLICIT_NEST);
        if declared || {
            self.call_leaf()?;
            output.flags.is(&key, FROZEN)
        } {
            return self.refused(&format!("Cannot declare {} twice", key_text(&key)), position);
        }
        self.call_leaf()?;
        output.flags.set(&key, EXPLICIT_NEST, false);
        self.call_leaf()?;
        if let Err(error) = output.data.nest(&key, true) {
            return walk_refused(self, error, "Cannot overwrite a value", position);
        }
        if !self.continues_with(position, "]") {
            return self.refused("Expected ']' at the end of a table declaration", position);
        }
        Ok((position + 1, key))
    }

    /// Read a `[[array]]` header. Takes the position of its first bracket and the output. Returns
    /// the position after it and the array's key.
    fn create_list_rule(&self, position: usize, output: &mut Output) -> Parsed<(usize, Vec<String>)> {
        let _frame = self.enter()?;
        let position = self.skip(position + 2, SPACES)?;
        let (position, key) = self.key(position)?;
        self.call_leaf()?;
        if output.flags.is(&key, FROZEN) {
            return self.refused(&format!("Cannot mutate immutable namespace {}", key_text(&key)), position);
        }
        self.call_leaf()?;
        output.flags.unset_all(&key);
        self.call_leaf()?;
        output.flags.set(&key, EXPLICIT_NEST, false);
        let appended = {
            let _frame = self.enter()?;
            self.call_leaf()?;
            output.data.append_to_array(&key)
        };
        if let Err(error) = appended {
            return walk_refused(self, error, "Cannot overwrite a value", position);
        }
        if !self.continues_with(position, "]]") {
            return self.refused("Expected ']]' at the end of an array declaration", position);
        }
        Ok((position + 2, key))
    }

    /// Read a key and its value under the current header. Takes the position, the output and the
    /// header's key. Returns the position after the value.
    fn key_value_rule(&self, position: usize, output: &mut Output, header: &[String]) -> Parsed<usize> {
        let _frame = self.enter()?;
        let (position, key, value) = self.key_value_pair(position)?;
        let (stem, parents) = key.split_last().expect("a key has a part");
        let absolute_parent: Vec<String> = header.iter().chain(parents).cloned().collect();
        for length in 1..key.len() {
            let container: Vec<String> = header.iter().chain(&key[..length]).cloned().collect();
            self.call_leaf()?;
            if output.flags.is(&container, EXPLICIT_NEST) {
                return self.refused(&format!("Cannot redefine namespace {}", key_text(&container)), position);
            }
            self.call_leaf()?;
            output.flags.add_pending(container, EXPLICIT_NEST);
        }
        self.call_leaf()?;
        if output.flags.is(&absolute_parent, FROZEN) {
            return self.refused(&format!("Cannot mutate immutable namespace {}", key_text(&absolute_parent)), position);
        }
        self.call_leaf()?;
        let nest = match output.data.nest(&absolute_parent, true) {
            Ok(nest) => nest,
            Err(error) => return walk_refused(self, error, "Cannot overwrite a value", position),
        };
        if nest.contains(stem) {
            return self.refused("Cannot overwrite a value", position);
        }
        let frozen = value.is_collection();
        nest.insert(stem.clone(), value);
        if frozen {
            self.call_leaf()?;
            let whole: Vec<String> = header.iter().chain(&key).cloned().collect();
            output.flags.set(&whole, FROZEN, true);
        }
        Ok(position)
    }

    /// Read a key, `=` and a value. Takes the position. Returns the position after the value, the
    /// key's parts and the value.
    pub fn key_value_pair(&self, position: usize) -> Parsed<(usize, Vec<String>, Item)> {
        let _frame = self.enter()?;
        let (position, key) = self.key(position)?;
        if self.at(position) != Some('=') {
            return self.refused("Expected '=' after a key in a key/value pair", position);
        }
        let position = self.skip(position + 1, SPACES)?;
        let (position, value) = self.value(position)?;
        Ok((position, key, value))
    }

    /// Read a key, dotted or not. Takes the position. Returns the position after it and its parts.
    fn key(&self, position: usize) -> Parsed<(usize, Vec<String>)> {
        let _frame = self.enter()?;
        let (position, part) = self.key_part(position)?;
        let mut key = vec![part];
        let mut position = self.skip(position, SPACES)?;
        loop {
            if self.at(position) != Some('.') {
                return Ok((position, key));
            }
            position = self.skip(position + 1, SPACES)?;
            let (after, part) = self.key_part(position)?;
            key.push(part);
            if key.len() > MAX_KEY_PARTS {
                let text = format!("TOML key has more than the allowed {MAX_KEY_PARTS} parts");
                return Err(TomlError::Raised { exception: ReadErrorKind::RecursionError, text });
            }
            position = self.skip(after, SPACES)?;
        }
    }

    /// Read one part of a key: bare, literal or basic. Takes the position. Returns the position
    /// after it and its text.
    fn key_part(&self, position: usize) -> Parsed<(usize, String)> {
        let _frame = self.enter()?;
        match self.at(position) {
            Some(ch) if ch.is_ascii() && BARE_KEY_CHARACTERS.contains(&(ch as u8)) => {
                let end = self.skip(position, BARE_KEY_CHARACTERS)?;
                Ok((end, self.source[position..end].to_string()))
            }
            Some('\'') => self.literal_string(position),
            Some('"') => self.one_line_basic_string(position),
            _ => self.refused("Invalid initial character for a key part", position),
        }
    }
}
