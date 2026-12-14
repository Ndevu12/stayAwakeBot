//! Reads an XML property list strictly, as main's `plistlib` does, refusing a file that is not a
//! well-formed plist.

use roxmltree::{Document, Node, ParsingOptions};

/// One value of a property list, to the depth a launch agent's keys need.
#[derive(Debug, Clone, PartialEq)]
pub enum PlistValue {
    Text(String),
    Integer(i128),
    Real(f64),
    Bool(bool),
    /// Raw data, by whether it holds any bytes.
    Data(bool),
    Date,
    Array(Vec<PlistValue>),
    /// A dictionary, by its keys and values in order.
    Dict(Vec<(String, PlistValue)>),
}

impl PlistValue {
    /// Tell whether the value counts as true, as Python's `bool()` answers. Returns the answer.
    pub fn is_truthy(&self) -> bool {
        match self {
            PlistValue::Text(text) => !text.is_empty(),
            PlistValue::Integer(number) => *number != 0,
            PlistValue::Real(number) => *number != 0.0,
            PlistValue::Bool(value) | PlistValue::Data(value) => *value,
            PlistValue::Date => true,
            PlistValue::Array(items) => !items.is_empty(),
            PlistValue::Dict(pairs) => !pairs.is_empty(),
        }
    }
}

const XML_STARTS: [&[u8]; 2] = [b"<?xml", b"<plist"];

/// Tell whether bytes start like an XML plist, byte-order mark and all, as `plistlib` detects one.
/// Takes the bytes. Returns the answer.
fn starts_as_xml(raw: &[u8]) -> bool {
    if XML_STARTS.iter().any(|start| raw.starts_with(start)) {
        return true;
    }
    let widened = |start: &[u8], big_endian: bool| -> Vec<u8> {
        start.iter().flat_map(|byte| if big_endian { [0, *byte] } else { [*byte, 0] }).collect()
    };
    XML_STARTS.iter().any(|start| {
        raw.strip_prefix(b"\xef\xbb\xbf".as_slice()).is_some_and(|rest| rest.starts_with(start))
            || raw.strip_prefix(b"\xfe\xff".as_slice()).is_some_and(|rest| rest.starts_with(&widened(start, true)))
            || raw.strip_prefix(b"\xff\xfe".as_slice()).is_some_and(|rest| rest.starts_with(&widened(start, false)))
    })
}

/// Decode an XML plist's bytes strictly: UTF-16 after its byte-order mark, else UTF-8. Takes the
/// bytes. Returns the text, or None when a byte is not valid.
fn strict_text(raw: &[u8]) -> Option<String> {
    let utf16 = |rest: &[u8], big_endian: bool| {
        let units: Vec<u16> = rest.chunks(2).map(|pair| if big_endian { u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) } else { u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) }).collect();
        String::from_utf16(&units).ok()
    };
    if let Some(rest) = raw.strip_prefix(b"\xfe\xff".as_slice()) {
        return utf16(rest, true);
    }
    if let Some(rest) = raw.strip_prefix(b"\xff\xfe".as_slice()) {
        return utf16(rest, false);
    }
    std::str::from_utf8(raw.strip_prefix(b"\xef\xbb\xbf".as_slice()).unwrap_or(raw)).ok().map(str::to_string)
}

fn element_text(node: Node<'_, '_>) -> String {
    node.descendants().filter(|child| child.is_text()).filter_map(|child| child.text()).collect()
}

fn integer(text: &str) -> Option<i128> {
    let trimmed = text.trim().replace('_', "");
    let (digits, sign) = match trimmed.strip_prefix('-') {
        Some(rest) => (rest.to_string(), -1),
        None => (trimmed.strip_prefix('+').unwrap_or(&trimmed).to_string(), 1),
    };
    let parsed = match digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
        Some(hex) => i128::from_str_radix(hex, 16).ok()?,
        None => digits.parse::<i128>().ok()?,
    };
    Some(sign * parsed)
}

fn value_of(node: Node<'_, '_>) -> Option<PlistValue> {
    let elements = || node.children().filter(Node::is_element);
    Some(match node.tag_name().name() {
        "string" => PlistValue::Text(element_text(node)),
        "integer" => PlistValue::Integer(integer(&element_text(node))?),
        "real" => PlistValue::Real(element_text(node).trim().parse().ok()?),
        "true" => PlistValue::Bool(true),
        "false" => PlistValue::Bool(false),
        "data" => PlistValue::Data(element_text(node).chars().any(|ch| !ch.is_whitespace() && ch != '=')),
        "date" => PlistValue::Date,
        "array" => PlistValue::Array(elements().map(value_of).collect::<Option<_>>()?),
        "dict" => {
            let mut pairs = Vec::new();
            let mut children = elements();
            while let Some(key) = children.next() {
                if key.tag_name().name() != "key" {
                    return None;
                }
                pairs.push((element_text(key), value_of(children.next()?)?));
            }
            PlistValue::Dict(pairs)
        }
        _ => return None,
    })
}

/// Read a property list strictly. Takes its bytes. Returns its top value, or None for anything but a
/// well-formed XML plist.
pub fn strict_plist(raw: &[u8]) -> Option<PlistValue> {
    if !starts_as_xml(raw) {
        return None;
    }
    let text = strict_text(raw)?;
    if text.contains("<!ENTITY") {
        return None;
    }
    let options = ParsingOptions { allow_dtd: true, ..ParsingOptions::default() };
    let document = Document::parse_with_options(&text, options).ok()?;
    let root = document.root_element();
    let top = if root.tag_name().name() == "plist" { root.children().find(Node::is_element)? } else { root };
    value_of(top)
}
