//! Reads an XML property list into values exactly as Python's `plistlib` reads one: the same
//! elements mapped to the same types, a later key replacing an earlier one, and the same documents
//! refused. A binary property list is read in `binary`.

mod binary;

pub use binary::{BINARY_PLIST_HEADER, is_binary_plist, read_binary_plist};

use crate::characters::{decimal_value, is_decimal};
use crate::data_value::{Date, DateTime, Value};
use crate::encodings::base64::decode_base64;
use crate::numbers::{float_from_text, int_from_text};

/// What is being built: a dictionary or an array, with its place among the values read.
enum Open {
    Dictionary(usize),
    Array(usize),
}

/// A value already read. A container holds the places of its members.
enum Read {
    Dictionary(Vec<(String, usize)>),
    Array(Vec<usize>),
    Plain(Value),
}

/// The reader's state: every value read, the containers open, the key waiting for its value and the
/// first value, the document's own.
struct Reader {
    values: Vec<Read>,
    open: Vec<Open>,
    key: Option<String>,
    root: Option<usize>,
}

impl Reader {
    /// Place a value where the open container takes it. Takes the value and the line it ends on.
    /// Returns its place, or why it is out of place.
    fn add(&mut self, value: Read, line: u32) -> Result<usize, String> {
        let place = self.values.len();
        self.values.push(value);
        match (self.key.take(), self.open.last()) {
            (Some(key), Some(Open::Dictionary(at))) => {
                let Read::Dictionary(entries) = &mut self.values[*at] else { unreachable!("a dictionary is open") };
                match entries.iter_mut().find(|(held, _)| *held == key) {
                    Some(entry) => entry.1 = place,
                    None => entries.push((key, place)),
                }
            }
            (Some(_), _) => return Err(format!("unexpected element at line {line}")),
            (None, None) => self.root = Some(place),
            (None, Some(Open::Array(at))) => {
                let Read::Array(items) = &mut self.values[*at] else { unreachable!("an array is open") };
                items.push(place);
            }
            (None, Some(Open::Dictionary(_))) => return Err(format!("unexpected element at line {line}")),
        }
        Ok(place)
    }

    /// Build the value at a place. Takes the place. Returns the value.
    fn value(&self, place: usize) -> Value {
        match &self.values[place] {
            Read::Plain(value) => value.clone(),
            Read::Array(items) => Value::list(items.iter().map(|item| self.value(*item)).collect()),
            Read::Dictionary(entries) => {
                Value::map(entries.iter().map(|(key, value)| (Value::Text(key.clone()), self.value(*value))).collect())
            }
        }
    }
}

/// Read a date written `YYYY-MM-DDTHH:MM:SSZ`, later parts left out from the right. Takes the text.
/// Returns the moment, or why it is not one.
fn date_time(text: &str) -> Result<Value, String> {
    let points: Vec<char> = text.chars().collect();
    let (mut parts, mut at) = (Vec::new(), 0);
    let number = |at: usize, width: usize| -> Option<u32> {
        let digits = points.get(at..at + width)?;
        digits.iter().all(|ch| is_decimal(*ch)).then(|| digits.iter().fold(0, |sum, ch| sum * 10 + decimal_value(*ch).unwrap_or(0)))
    };
    let Some(year) = number(0, 4) else { return Err(format!("not a plist date: {text:?}")) };
    parts.push(year);
    at += 4;
    for separator in ['-', '-', 'T', ':', ':'] {
        match (points.get(at), number(at + 1, 2)) {
            (Some(found), Some(part)) if *found == separator => {
                parts.push(part);
                at += 3;
            }
            _ => break,
        }
    }
    if points.get(at) != Some(&'Z') || parts.len() < 3 {
        return Err(format!("not a plist date: {text:?}"));
    }
    parts.resize(6, 0);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let (month, day) = (parts[1], parts[2]);
    if year == 0 || !(1..=12).contains(&month) || day == 0 || day > days[month as usize - 1] || parts[3] > 23 || parts[4] > 59 || parts[5] > 59 {
        return Err(format!("not a valid date: {text:?}"));
    }
    let date = Date { year: year as u16, month: month as u8, day: day as u8 };
    Ok(Value::DateTime(DateTime { date, hour: parts[3] as u8, minute: parts[4] as u8, second: parts[5] as u8, microsecond: 0, utc_offset_minutes: None }))
}

/// Read the plain value an element ends. Takes the element's name and the text gathered after the
/// last element opened, which an element holding text uses up. Returns the value, None for an
/// element that ends no value, or why the text is not one.
fn plain_value(name: &str, data: &mut String) -> Result<Option<Value>, String> {
    if !matches!(name, "string" | "integer" | "real" | "data" | "date") {
        return Ok(match name {
            "true" => Some(Value::Bool(true)),
            "false" => Some(Value::Bool(false)),
            _ => None,
        });
    }
    let text = std::mem::take(data);
    let text = text.as_str();
    Ok(Some(match name {
        "string" => Value::Text(text.to_string()),
        "integer" if text.starts_with("0x") || text.starts_with("0X") => Value::integer(int_from_text(text, 16).map_err(|error| error.message(text))?),
        "integer" => Value::integer(int_from_text(text, 10).map_err(|error| error.message(text))?),
        "real" => Value::Float(float_from_text(text).map_err(|error| error.message(text))?),
        "data" => Value::Bytes(decode_base64(text.as_bytes())?.into()),
        _ => date_time(text)?,
    }))
}

/// The options every parse takes: a document type allowed.
fn parsing_options<'a>() -> roxmltree::ParsingOptions<'a> {
    roxmltree::ParsingOptions { allow_dtd: true, ..roxmltree::ParsingOptions::default() }
}

/// What the document type holds that expat refuses.
#[derive(Debug, PartialEq, Eq)]
enum RefusedDeclaration {
    Entity,
    TagInAttributeDefault,
}

/// Find what the document type holds that expat refuses, outside comments, processing instructions
/// and quoted text other than an attribute's default. Takes the text before the root element.
/// Returns it, or None.
fn refused_declaration(prolog: &str) -> Option<RefusedDeclaration> {
    let (mut rest, mut in_attribute_list) = (prolog, false);
    while let Some(ch) = rest.chars().next() {
        let skipped = if rest.starts_with("<!--") {
            rest.find("-->").map(|end| end + 3)
        } else if rest.starts_with("<?") {
            rest.find("?>").map(|end| end + 2)
        } else if ch == '"' || ch == '\'' {
            let end = rest[1..].find(ch).map_or(rest.len(), |end| end + 2);
            if in_attribute_list && rest[..end].contains('<') {
                return Some(RefusedDeclaration::TagInAttributeDefault);
            }
            Some(end)
        } else if rest.starts_with("<!ENTITY") {
            return Some(RefusedDeclaration::Entity);
        } else {
            if rest.starts_with("<!ATTLIST") {
                in_attribute_list = true;
            } else if ch == '>' {
                in_attribute_list = false;
            }
            Some(ch.len_utf8())
        };
        rest = skipped.map_or("", |end| &rest[end..]);
    }
    None
}

/// Tell whether expat passes over a reference to an entity it does not know. Takes the text.
/// Returns the answer.
fn passes_over_unknown_entities(text: &str) -> bool {
    let mut rest = text.trim_start();
    if rest.starts_with("<?xml") {
        let declaration = &rest[..rest.find("?>").unwrap_or(rest.len())];
        let standalone = declaration.split_once("standalone").map(|(_, after)| after.trim_start());
        let value = standalone.and_then(|after| after.strip_prefix('=')).map(|after| after.trim_start());
        if value.is_some_and(|value| value.starts_with("\"yes\"") || value.starts_with("'yes'")) {
            return false;
        }
    }
    loop {
        rest = rest.trim_start();
        let end = if rest.starts_with("<!--") {
            rest.find("-->").map(|end| end + 3)
        } else if rest.starts_with("<?") {
            rest.find("?>").map(|end| end + 2)
        } else {
            break;
        };
        rest = end.map_or("", |end| &rest[end..]);
    }
    let Some(after) = rest.strip_prefix("<!DOCTYPE") else { return false };
    let after = after.trim_start();
    let name_end = after.find(|ch: char| ch.is_whitespace() || ch == '[' || ch == '>').unwrap_or(after.len());
    let named = after[name_end..].trim_start();
    named.starts_with("SYSTEM") || named.starts_with("PUBLIC")
}

/// Find where a reference roxmltree did not know sits. Takes the text, the reference's name and its
/// line and column. Returns the range the reference takes, or None for a reference not found there.
fn reference_at(text: &str, name: &str, at: roxmltree::TextPos) -> Option<std::ops::Range<usize>> {
    let line_start: usize = text.split_inclusive('\n').take(at.row as usize - 1).map(str::len).sum();
    let column = text[line_start..].char_indices().nth(at.col as usize - 1).map(|(offset, _)| offset)?;
    let start = line_start + column;
    let reference = format!("&{name};");
    text[start..].starts_with(&reference).then(|| start..start + reference.len())
}

/// Drop each reference to an entity no one defines, where expat passes over them. Takes the text.
/// Returns the text.
fn without_unknown_references(text: &str) -> String {
    let mut text = text.to_string();
    if !passes_over_unknown_entities(&text) {
        return text;
    }
    for _ in 0..text.matches('&').count() {
        let unknown = match roxmltree::Document::parse_with_options(&text, parsing_options()) {
            Err(roxmltree::Error::UnknownEntityReference(name, at)) => reference_at(&text, &name, at),
            _ => None,
        };
        let Some(range) = unknown else { break };
        text.replace_range(range, "");
    }
    text
}

/// Read an XML property list. Takes its text. Returns the document's value, or why it cannot be read.
pub fn read_xml_plist(text: &str) -> Result<Value, String> {
    let text = without_unknown_references(text);
    let document = roxmltree::Document::parse_with_options(&text, parsing_options()).map_err(|error| error.to_string())?;
    match refused_declaration(&text[..document.root_element().range().start]) {
        Some(RefusedDeclaration::Entity) => return Err("XML entity declarations are not supported in plist files".to_string()),
        Some(RefusedDeclaration::TagInAttributeDefault) => return Err("not well-formed (invalid token)".to_string()),
        None => {}
    }
    let mut reader = Reader { values: Vec::new(), open: Vec::new(), key: None, root: None };
    let mut data = String::new();
    let mut pending: Vec<(roxmltree::Node, bool)> = document.root().children().rev().map(|child| (child, false)).collect();
    while let Some((node, closing)) = pending.pop() {
        match (node, closing) {
            (node, false) if node.is_element() => {
                pending.push((node, true));
                pending.extend(node.children().rev().map(|child| (child, false)));
                data.clear();
                let line = document.text_pos_at(node.range().start).row;
                match node.tag_name().name() {
                    "dict" => {
                        let place = reader.add(Read::Dictionary(Vec::new()), line)?;
                        reader.open.push(Open::Dictionary(place));
                    }
                    "array" => {
                        let place = reader.add(Read::Array(Vec::new()), line)?;
                        reader.open.push(Open::Array(place));
                    }
                    _ => {}
                }
            }
            (node, false) if node.is_text() => data.push_str(node.text().unwrap_or_default()),
            (node, true) => {
                let line = document.text_pos_at(node.range().end).row;
                match node.tag_name().name() {
                    "dict" => {
                        if let Some(key) = reader.key.as_deref().filter(|key| !key.is_empty()) {
                            return Err(format!("missing value for key '{key}' at line {line}"));
                        }
                        reader.open.pop();
                    }
                    "array" => {
                        reader.open.pop();
                    }
                    "key" => {
                        if reader.key.as_deref().is_some_and(|key| !key.is_empty()) || !matches!(reader.open.last(), Some(Open::Dictionary(_))) {
                            return Err(format!("unexpected key at line {line}"));
                        }
                        reader.key = Some(std::mem::take(&mut data));
                    }
                    name => {
                        if let Some(value) = plain_value(name, &mut data)? {
                            reader.add(Read::Plain(value), line)?;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(reader.root.map_or(Value::Null, |root| reader.value(root)))
}
