//! Reads a macOS launch agent's plist into an autorun entry: what it runs and the triggers that
//! re-run it, read strictly, else tag by tag.

use std::path::Path;

use super::listing::regular_bytes;
use super::plist_lenient::{lenient_launch_keys, LaunchKeys};
use super::plist_strict::{strict_plist, PlistValue};
use crate::host::autorun::entry::{AutorunEntry, LAUNCH_AGENT};

const MOST_READ_LENIENTLY: usize = 1 << 20;
const BINARY_PLIST_START: &[u8] = b"bplist00";

/// Turns a binary plist file into XML plist bytes, or answers None where it cannot.
pub type BinaryPlistReader<'a> = &'a dyn Fn(&Path) -> Option<Vec<u8>>;

fn utf32_lossy(rest: &[u8], big_endian: bool) -> String {
    rest.chunks(4)
        .map(|unit| match <[u8; 4]>::try_from(unit) {
            Ok(bytes) => char::from_u32(if big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }).unwrap_or('\u{fffd}'),
            Err(_) => '\u{fffd}',
        })
        .collect()
}

fn utf16_lossy(rest: &[u8], big_endian: bool) -> String {
    let units: Vec<u16> = rest.chunks_exact(2).map(|pair| if big_endian { u16::from_be_bytes([pair[0], pair[1]]) } else { u16::from_le_bytes([pair[0], pair[1]]) }).collect();
    let mut text = String::from_utf16_lossy(&units);
    if rest.len() % 2 == 1 {
        text.push('\u{fffd}');
    }
    text
}

/// Give plist bytes as text, honouring a byte-order mark that yields plist text, else as UTF-8 with
/// each bad sequence replaced. Takes the bytes. Returns the text.
pub fn plist_text(raw: &[u8]) -> String {
    let marked: [(&[u8], fn(&[u8]) -> String); 4] = [
        (b"\xff\xfe\x00\x00", |rest| utf32_lossy(rest, false)),
        (b"\x00\x00\xfe\xff", |rest| utf32_lossy(rest, true)),
        (b"\xff\xfe", |rest| utf16_lossy(rest, false)),
        (b"\xfe\xff", |rest| utf16_lossy(rest, true)),
    ];
    if let Some((mark, decode)) = marked.iter().find(|(mark, _)| raw.starts_with(mark)) {
        let text = decode(&raw[mark.len()..]);
        if text.contains("<plist") || text.contains("<dict") {
            return text;
        }
    }
    String::from_utf8_lossy(raw).into_owned()
}

/// Read a plist's launch keys. Takes its bytes, its path and the binary plist reader. Returns the
/// keys and whether they were read without loss.
pub fn launch_keys(raw: &[u8], path: &Path, binary: BinaryPlistReader<'_>) -> (LaunchKeys, bool) {
    let strict = if raw.starts_with(BINARY_PLIST_START) { binary(path).and_then(|xml| strict_plist(&xml)) } else { strict_plist(raw) };
    if let Some(top) = strict {
        let PlistValue::Dict(pairs) = top else { return (LaunchKeys::new(), true) };
        return (pairs.into_iter().map(|(key, value)| (key, Some(value))).collect(), true);
    }
    if raw.len() > MOST_READ_LENIENTLY {
        return (LaunchKeys::new(), false);
    }
    let text = plist_text(raw);
    if text.contains("<!ENTITY") {
        return (LaunchKeys::new(), false);
    }
    lenient_launch_keys(&text).map_or((LaunchKeys::new(), false), |keys| (keys, true))
}

/// Write a plist value as Python's `str()` writes it. Takes the value. Returns the text.
pub fn python_text(value: &PlistValue) -> String {
    match value {
        PlistValue::Text(text) => text.clone(),
        PlistValue::Integer(number) => number.to_string(),
        PlistValue::Bool(true) => "True".to_string(),
        PlistValue::Bool(false) => "False".to_string(),
        PlistValue::Real(number) if number.is_nan() => "nan".to_string(),
        PlistValue::Real(number) if number.is_infinite() => if *number > 0.0 { "inf" } else { "-inf" }.to_string(),
        PlistValue::Real(number) if number.fract() == 0.0 && number.abs() < 1e16 => format!("{number:.1}"),
        PlistValue::Real(number) => number.to_string(),
        PlistValue::Data(_) | PlistValue::Date | PlistValue::Array(_) | PlistValue::Dict(_) => format!("{value:?}"),
    }
}

fn truthy(keys: &LaunchKeys, key: &str) -> bool {
    keys.get(key).is_some_and(|value| value.as_ref().is_some_and(PlistValue::is_truthy))
}

/// Read one launch agent plist into an entry. Takes its path and the binary plist reader. Returns the
/// entry, or None for an unreadable file.
pub fn launch_agent_entry(path: &Path, binary: BinaryPlistReader<'_>) -> Option<AutorunEntry> {
    let raw = regular_bytes(path)?;
    let (keys, readable) = launch_keys(&raw, path, binary);
    let mut entry = AutorunEntry::new(LAUNCH_AGENT, path);
    match (keys.get("ProgramArguments"), keys.get("Program")) {
        (Some(Some(PlistValue::Array(items))), _) if !items.is_empty() => entry.argv = items.iter().map(python_text).collect(),
        (_, Some(Some(PlistValue::Text(program)))) => entry.argv = vec![program.clone()],
        _ => {}
    }
    if truthy(&keys, "RunAtLoad") {
        entry.persistence.push("run-at-load".to_string());
    }
    if truthy(&keys, "KeepAlive") {
        entry.persistence.push("keep-alive".to_string());
    }
    if let Some(Some(interval @ (PlistValue::Integer(_) | PlistValue::Bool(_)))) = keys.get("StartInterval") {
        entry.persistence.push(format!("poll-interval={}s", python_text(interval)));
    }
    if truthy(&keys, "StartCalendarInterval") {
        entry.persistence.push("scheduled".to_string());
    }
    if truthy(&keys, "WatchPaths") || truthy(&keys, "QueueDirectories") {
        entry.persistence.push("watch-triggered".to_string());
    }
    entry.body = plist_text(&raw);
    entry.shell_lines = if !entry.argv.is_empty() {
        vec![entry.argv.join(" ")]
    } else if readable {
        Vec::new()
    } else {
        vec![entry.body.clone()]
    };
    Some(entry)
}
