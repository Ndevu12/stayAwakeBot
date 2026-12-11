//! Reads the fields of a Git LFS pointer three ways: a pointer and nothing else, git-lfs's own
//! decoding, and any lines naming an object.

use crate::programs::git::lfs::{POINTER_MAX_BYTES, SPEC_URLS};

const POINTER_KEYS: [&[u8]; 3] = [b"version", b"oid", b"size"];
const SHA256_PREFIX: &[u8] = b"sha256:";

/// An object a pointer names: its sha256 id and its size, the largest size for one past it.
pub type NamedObject = (String, u64);

/// Tell whether a pointer value is a sha256 reference. Takes the value. Returns the answer.
pub fn is_sha256_ref(value: &[u8]) -> bool {
    value.strip_prefix(SHA256_PREFIX).is_some_and(|digest| digest.len() == 64 && digest.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
}

/// Tell whether a pointer key names an extension. Takes the key. Returns the answer.
fn is_extension_key(key: &[u8]) -> bool {
    let parts: Vec<&[u8]> = key.splitn(3, |byte| *byte == b'-').collect();
    let named: Vec<u8> = parts.get(2).map(|name| name.iter().copied().filter(|byte| *byte != b'_').collect()).unwrap_or_default();
    parts.len() == 3 && parts[0] == b"ext" && parts[1].len() == 1 && parts[1][0].is_ascii_digit() && !named.is_empty() && named.iter().all(u8::is_ascii_alphanumeric)
}

/// Tell whether a key opens the way git-lfs's extension keys open: `ext-`, a digit, `-`, then a
/// letter, digit or underscore. Takes the key. Returns the answer.
fn opens_as_extension_key(key: &[u8]) -> bool {
    key.len() >= 7 && key.starts_with(b"ext-") && key[4].is_ascii_digit() && key[5] == b'-' && (key[6].is_ascii_alphanumeric() || key[6] == b'_')
}

/// Read a pointer's size. Takes the value. Returns the size, the largest size for one past it, or
/// None for anything but a whole number of zero or more.
pub fn size_of(value: &[u8]) -> Option<u64> {
    let signed = matches!(value.first(), Some(b'+' | b'-'));
    let digits = if signed { &value[1..] } else { value };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let size = digits.iter().fold(0u64, |size, digit| size.saturating_mul(10).saturating_add(u64::from(digit - b'0')));
    (value.first() != Some(&b'-') || size == 0).then_some(size)
}

/// Trim ASCII white space from both ends, as `bytes.strip()` does. Takes the bytes. Returns them
/// trimmed.
pub fn ascii_stripped(data: &[u8]) -> &[u8] {
    data.trim_ascii()
}

/// Split bytes at their first space. Takes the bytes. Returns what comes before it, whether there
/// was one, and what comes after it.
fn partition(line: &[u8]) -> (&[u8], bool, &[u8]) {
    match line.iter().position(|byte| *byte == b' ') {
        Some(at) => (&line[..at], true, &line[at + 1..]),
        None => (line, false, &[]),
    }
}

/// Tell whether a line is a pointer's version line. Takes the line. Returns the answer.
fn is_version_line(line: &[u8]) -> bool {
    SPEC_URLS.iter().any(|url| line.strip_prefix(b"version ".as_slice()) == Some(*url))
}

/// Split stored bytes into a pointer's fields. Takes the bytes. Returns each key's value when every
/// line is one a Git LFS pointer holds and it names an object, else None.
pub fn fields(data: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    if data.is_empty() || data.len() > POINTER_MAX_BYTES {
        return None;
    }
    let lines: Vec<&[u8]> = ascii_stripped(data).split(|byte| *byte == b'\n').collect();
    if !is_version_line(lines[0]) {
        return None;
    }
    let mut fields: Vec<(&[u8], &[u8])> = Vec::new();
    for line in &lines[1..] {
        let (key, spaced, value) = partition(line);
        let known = (key == b"oid" && is_sha256_ref(value))
            || (key == b"size" && !value.is_empty() && value.iter().all(u8::is_ascii_digit) && value.len() <= 20)
            || (is_extension_key(key) && is_sha256_ref(value));
        if !spaced || fields.iter().any(|(seen, _)| *seen == key) || !known {
            return None;
        }
        fields.push((key, value));
    }
    let has = |wanted: &[u8]| fields.iter().any(|(key, _)| *key == wanted);
    (has(b"oid") && has(b"size")).then_some(fields)
}

/// Decode a pointer the way git-lfs decodes one. Takes the trimmed first bytes of a stored file, at
/// most a pointer's length. Returns the object's sha256 id and size, or None when git-lfs reads
/// none.
pub fn decoded(trimmed: &[u8]) -> Option<NamedObject> {
    let mut fields: Vec<&[u8]> = Vec::new();
    let mut extensions: Vec<(&[u8], &[u8])> = Vec::new();
    for line in trimmed.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let (key, spaced, value) = partition(line);
        if !spaced || fields.len() == POINTER_KEYS.len() {
            return None;
        }
        if key == POINTER_KEYS[fields.len()] {
            fields.push(value);
        } else if opens_as_extension_key(key) {
            match extensions.iter_mut().find(|(seen, _)| *seen == key) {
                Some(held) => held.1 = value,
                None => extensions.push((key, value)),
            }
        } else {
            return None;
        }
    }
    let size = size_of(fields.get(2).copied().unwrap_or_default())?;
    let version_known = fields.first().is_some_and(|version| SPEC_URLS.contains(version));
    let oid = fields.get(1).copied().unwrap_or_default();
    let mut digits: Vec<u8> = extensions.iter().map(|(key, _)| key[4]).collect();
    digits.sort_unstable();
    digits.dedup();
    let extensions_known = extensions.iter().all(|(_, value)| is_sha256_ref(value)) && digits.len() == extensions.len();
    let named = version_known && is_sha256_ref(oid) && size < 1 << 63 && extensions_known;
    named.then(|| (String::from_utf8_lossy(&oid[SHA256_PREFIX.len()..]).into_owned(), size))
}

/// Find the object a pointer's lines name, in any order and among any other lines. Takes the
/// trimmed bytes, at most a pointer's length. Returns the object's sha256 id and size, or None when
/// they name none.
pub fn listed(trimmed: &[u8]) -> Option<NamedObject> {
    let lines: Vec<&[u8]> = trimmed.split(|byte| *byte == b'\n').map(ascii_stripped).collect();
    if !lines.iter().any(|line| is_version_line(line)) {
        return None;
    }
    let (mut oid, mut size) = (None, None);
    for line in lines {
        let (key, _, value) = partition(line);
        if key == b"oid" && is_sha256_ref(value) {
            oid = Some(&value[SHA256_PREFIX.len()..]);
        } else if key == b"size" && size_of(value).is_some() {
            size = size_of(value);
        }
    }
    Some((String::from_utf8_lossy(oid?).into_owned(), size?))
}
