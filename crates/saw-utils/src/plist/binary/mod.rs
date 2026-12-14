//! Reads a binary property list into values exactly as Python's `plistlib` reads one: the same
//! objects mapped to the same types, a collection that holds itself kept as one, and the same
//! documents refused.

mod dates;
mod keys;

use std::rc::Rc;

use crate::data_value::{Document, Shared, Value};
use crate::numbers::UnboundedInt;
use dates::moment_after_2001;
use keys::Entries;

/// The bytes a binary property list starts with.
pub const BINARY_PLIST_HEADER: &[u8] = b"bplist00";
const TRAILER_LENGTH: usize = 32;
/// How deep collections nest before the document is refused, near the depth where Python stops
/// recursing.
const MOST_NESTED: usize = 900;

/// Tell whether bytes are a binary property list, as `plistlib` tells. Takes them. Returns the answer.
pub fn is_binary_plist(raw: &[u8]) -> bool {
    raw.starts_with(BINARY_PLIST_HEADER)
}

/// Read a number written big-endian. Takes its bytes. Returns it, or None for one past 64 bits.
fn unsigned(bytes: &[u8]) -> Option<u64> {
    let significant = &bytes[bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len())..];
    (significant.len() <= 8).then(|| significant.iter().fold(0, |number, byte| number << 8 | u64::from(*byte)))
}

/// Read an integer written big-endian. Takes its bytes and whether its top bit is a sign. Returns it.
fn integer(bytes: &[u8], signed: bool) -> Value {
    let digits: Vec<u32> = bytes.iter().map(|byte| u32::from(*byte)).collect();
    let magnitude = UnboundedInt::from_power_of_two_digits(&digits, 8);
    if !(signed && bytes.first().is_some_and(|byte| byte & 0x80 != 0)) {
        return Value::integer(magnitude);
    }
    let mut range = vec![1];
    range.extend(std::iter::repeat_n(0, bytes.len()));
    Value::integer(magnitude.plus(&UnboundedInt::from_power_of_two_digits(&range, 8).negated()))
}

/// A place in the document and the bytes from it on.
struct Cursor<'a> {
    raw: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    /// Take bytes from the place on, fewer at the end of the document. Takes how many. Returns them.
    fn up_to(&mut self, count: usize) -> &'a [u8] {
        let start = self.at.min(self.raw.len());
        let end = start.saturating_add(count).min(self.raw.len());
        self.at = end;
        &self.raw[start..end]
    }

    /// Take bytes from the place on. Takes how many. Returns them, or None past the end.
    fn exactly(&mut self, count: usize) -> Option<&'a [u8]> {
        let bytes = self.up_to(count);
        (bytes.len() == count).then_some(bytes)
    }

    /// Take a float. Returns it, or None past the end.
    fn float<const WIDTH: usize>(&mut self) -> Option<[u8; WIDTH]> {
        self.exactly(WIDTH)?.try_into().ok()
    }

    /// Take the size of an object, held in its token or in an integer after it. Takes the token's
    /// low half. Returns the size, or None past the end.
    fn size(&mut self, low: u8) -> Option<usize> {
        if low != 0xF {
            return Some(usize::from(low));
        }
        let width = 1 << (self.exactly(1)?[0] & 0x3);
        usize::try_from(unsigned(self.exactly(width)?)?).ok()
    }

    /// Take the bytes of an object sized in units. Takes the token's low half and the bytes a unit
    /// holds. Returns them, or None past the end.
    fn sized(&mut self, low: u8, unit: usize) -> Option<&'a [u8]> {
        let size = self.size(low)?;
        self.exactly(size.checked_mul(unit)?)
    }

    /// Take numbers of one width. Takes how many and their width. Returns each, None for one past
    /// 64 bits, or None for the whole past the end or of no width.
    fn numbers(&mut self, count: usize, width: usize) -> Option<Vec<Option<usize>>> {
        let bytes = self.exactly(count.checked_mul(width)?)?;
        if width == 0 {
            return None;
        }
        Some(bytes.chunks(width).map(|number| unsigned(number).and_then(|number| usize::try_from(number).ok())).collect())
    }
}

/// The reader's state: the document, its objects' offsets and each object already read.
struct Reader<'a> {
    raw: &'a [u8],
    reference_size: usize,
    offsets: Vec<Option<usize>>,
    objects: Vec<Option<Value>>,
    document: Rc<Document>,
}

impl Reader<'_> {
    /// Read an object, once. Takes its reference and how deep it sits. Returns it, or None when
    /// the document is refused.
    fn object(&mut self, reference: Option<usize>, depth: usize) -> Option<Value> {
        let index = reference.filter(|index| *index < self.objects.len())?;
        if let Some(read) = &self.objects[index] {
            return Some(read.clone());
        }
        if depth > MOST_NESTED {
            return None;
        }
        let mut cursor = Cursor { raw: self.raw, at: self.offsets[index]? };
        let token = cursor.exactly(1)?[0];
        let low = token & 0x0F;
        let value = match (token, token & 0xF0) {
            (0x00, _) => Value::Null,
            (0x08, _) => Value::Bool(false),
            (0x09, _) => Value::Bool(true),
            (0x0F, _) => Value::Bytes(Rc::from(&[][..])),
            (_, 0x10) => integer(cursor.up_to(1 << low), low >= 3),
            (0x22, _) => Value::Float(f64::from(f32::from_be_bytes(cursor.float()?))),
            (0x23, _) => Value::Float(f64::from_be_bytes(cursor.float()?)),
            (0x33, _) => Value::DateTime(moment_after_2001(f64::from_be_bytes(cursor.float()?))?),
            (_, 0x40) => Value::Bytes(Rc::from(cursor.sized(low, 1)?)),
            (_, 0x50) => {
                Value::Text(String::from_utf8(cursor.sized(low, 1)?.to_vec()).ok().filter(|text| text.is_ascii())?)
            }
            (_, 0x60) => {
                let units: Vec<u16> = cursor.sized(low, 2)?.chunks_exact(2).map(|unit| u16::from_be_bytes([unit[0], unit[1]])).collect();
                Value::Text(String::from_utf16(&units).ok()?)
            }
            (_, 0x80) => Value::Uid(unsigned(cursor.up_to(1 + usize::from(low)))?),
            (_, 0xA0) => self.array(index, &mut cursor, low, depth)?,
            (_, 0xD0) => self.dictionary(index, &mut cursor, low, depth)?,
            _ => return None,
        };
        self.objects[index] = Some(value.clone());
        Some(value)
    }

    /// Read an array, held as read before its items are. Takes its reference, the place after its
    /// token, the token's low half and how deep it sits. Returns it, or None when refused.
    fn array(&mut self, index: usize, cursor: &mut Cursor, low: u8, depth: usize) -> Option<Value> {
        let size = cursor.size(low)?;
        let references = cursor.numbers(size, self.reference_size)?;
        let position = self.document.new_sequence();
        let array = Value::List(Shared::in_document(&self.document, position));
        self.objects[index] = Some(array.clone());
        let items = references.into_iter().map(|reference| self.object(reference, depth + 1)).collect::<Option<Vec<_>>>()?;
        Document::fill_sequence(&self.document, position, &items);
        Some(array)
    }

    /// Read a dictionary, held as read before its entries are, each value read before its key.
    /// Takes its reference, the place after its token, the token's low half and how deep it sits.
    /// Returns it, or None when refused.
    fn dictionary(&mut self, index: usize, cursor: &mut Cursor, low: u8, depth: usize) -> Option<Value> {
        let size = cursor.size(low)?;
        let key_references = cursor.numbers(size, self.reference_size)?;
        let value_references = cursor.numbers(size, self.reference_size)?;
        let position = self.document.new_mapping();
        let dictionary = Value::Map(Shared::in_document(&self.document, position));
        self.objects[index] = Some(dictionary.clone());
        let mut entries = Entries::default();
        for (key_reference, value_reference) in key_references.into_iter().zip(value_references) {
            let value = self.object(value_reference, depth + 1)?;
            let key = self.object(key_reference, depth + 1)?;
            entries.insert(key, key_reference?, value)?;
        }
        Document::fill_mapping(&self.document, position, &entries.into_entries());
        Some(dictionary)
    }
}

/// Read a binary property list. Takes its bytes. Returns the document's value, or None when refused.
fn read(raw: &[u8]) -> Option<Value> {
    let trailer = &raw[raw.len().checked_sub(TRAILER_LENGTH)?..];
    let field = |at: usize| unsigned(&trailer[at..at + 8]).and_then(|number| usize::try_from(number).ok());
    let (offset_size, reference_size) = (usize::from(trailer[6]), usize::from(trailer[7]));
    let mut table = Cursor { raw, at: field(24)? };
    let offsets = table.numbers(field(8)?, offset_size)?;
    let objects = vec![None; offsets.len()];
    let mut reader = Reader { raw, reference_size, offsets, objects, document: Document::new() };
    reader.object(field(16), 0)
}

/// Read a binary property list. Takes its bytes. Returns the document's value, or why it cannot be read.
pub fn read_binary_plist(raw: &[u8]) -> Result<Value, String> {
    read(raw).ok_or_else(|| "Invalid file".to_string())
}
