//! Reads Python's HTML character references from the data file written from Python.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

const DATA: &str = include_str!("../../data/html_entities.txt");

/// The references the data file holds.
#[derive(Default)]
pub(super) struct References {
    /// Each named reference, with and without its `;`, and the text it stands for.
    pub named: HashMap<&'static str, String>,
    /// The numeric references HTML maps to another character.
    pub replaced: HashMap<u32, char>,
    /// The code points a numeric reference to is dropped.
    pub dropped: HashSet<u32>,
}

static REFERENCES: LazyLock<References> =
    LazyLock::new(|| read(DATA).unwrap_or_else(|why| panic!("the HTML reference data is malformed: {why}")));

/// Return the references, read once. Returns them.
pub(super) fn references() -> &'static References {
    &REFERENCES
}

/// Read a hex code point. Takes the field. Returns the code point, or why it is not one.
fn code(field: &str) -> Result<u32, String> {
    u32::from_str_radix(field, 16).ok().filter(|code| *code < 0x11_0000).ok_or_else(|| format!("a bad code point {field:?}"))
}

/// Read a hex code point that is a character. Takes the field. Returns the character, or why it is
/// not one.
fn character(field: &str) -> Result<char, String> {
    char::from_u32(code(field)?).ok_or_else(|| format!("a surrogate {field:?}"))
}

/// Read the data file's text. Takes it. Returns the references, or why a line is bad.
fn read(text: &'static str) -> Result<References, String> {
    let mut references = References::default();
    for line in text.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let fields: Vec<&'static str> = line.split(' ').collect();
        match fields.as_slice() {
            ["python", _] => {}
            ["named", name, points @ ..] if !points.is_empty() => {
                let value = points.iter().map(|field| character(field)).collect::<Result<String, String>>()?;
                references.named.insert(name, value);
            }
            ["replaced", from, to] => {
                references.replaced.insert(code(from)?, character(to)?);
            }
            ["dropped", dropped] => {
                references.dropped.insert(code(dropped)?);
            }
            _ => return Err(format!("an unknown line {line:?}")),
        }
    }
    Ok(references)
}
