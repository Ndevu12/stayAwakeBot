//! The settings git takes from `GIT_CONFIG_COUNT` and `GIT_CONFIG_PARAMETERS`.

use std::collections::BTreeMap;
use std::ffi::{c_int, c_ulong, OsStr, OsString};

/// The most settings `GIT_CONFIG_COUNT` may name before saw stops reading them, as main bounds it.
const MOST_COUNTED_SETTINGS: u128 = 10_000;

/// One setting git takes from the environment: its key in git's canonical form and its value, none
/// for a key given without one, each in git's own bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentSetting {
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
}

/// Why the settings the environment gives git cannot be listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlisted {
    /// git refuses them: it stops with `unable to parse command-line config` before it reads
    /// anything else (`do_git_config_sequence`, config.c lines 1613-1614).
    GitRefuses,
    /// A variable holds text this system cannot hand git exactly, or `GIT_CONFIG_COUNT` names more
    /// settings than saw reads.
    NotCarried,
}

/// The settings git takes from an environment, in git's order.
pub fn environment_settings(env: &BTreeMap<OsString, OsString>) -> Result<Vec<EnvironmentSetting>, Unlisted> {
    let get = |name: &str| env.get(OsStr::new(name)).map(|value| git_bytes(value)).transpose();
    let mut settings = Vec::new();
    if let Some(count) = get("GIT_CONFIG_COUNT")? {
        for index in 0..counted_settings(count)? {
            let key = get(&format!("GIT_CONFIG_KEY_{index}"))?.ok_or(Unlisted::GitRefuses)?;
            let value = get(&format!("GIT_CONFIG_VALUE_{index}"))?.ok_or(Unlisted::GitRefuses)?;
            settings.push(setting(key, Some(value))?);
        }
    }
    if let Some(listed) = get("GIT_CONFIG_PARAMETERS")? {
        listed_settings(listed, &mut settings)?;
    }
    Ok(settings)
}

/// A variable's value in the bytes git reads.
fn git_bytes(value: &OsStr) -> Result<&[u8], Unlisted> {
    if cfg!(windows) { value.to_str().map(str::as_bytes).ok_or(Unlisted::NotCarried) } else { Ok(value.as_encoded_bytes()) }
}

/// The count `GIT_CONFIG_COUNT` gives git.
fn counted_settings(text: &[u8]) -> Result<u128, Unlisted> {
    let mut at = text.iter().position(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')).unwrap_or(text.len());
    let negative = text.get(at) == Some(&b'-');
    if matches!(text.get(at), Some(b'-' | b'+')) {
        at += 1;
    }
    let digits_start = at;
    let largest = u128::from(c_ulong::MAX);
    let mut magnitude: u128 = 0;
    while let Some(digit) = text.get(at).filter(|byte| byte.is_ascii_digit()) {
        magnitude = (magnitude * 10 + u128::from(digit - b'0')).min(largest + 1);
        at += 1;
    }
    if at == digits_start {
        return if text.is_empty() { Ok(0) } else { Err(Unlisted::GitRefuses) };
    }
    if at != text.len() {
        return Err(Unlisted::GitRefuses);
    }
    let count = match magnitude {
        over if over > largest => largest,
        _ if negative => (largest + 1 - magnitude) % (largest + 1),
        _ => magnitude,
    };
    if count > u128::from(c_int::MAX.unsigned_abs()) {
        return Err(Unlisted::GitRefuses);
    }
    if count > MOST_COUNTED_SETTINGS {
        return Err(Unlisted::NotCarried);
    }
    Ok(count)
}

/// Add the settings a `GIT_CONFIG_PARAMETERS` list holds.
fn listed_settings(text: &[u8], settings: &mut Vec<EnvironmentSetting>) -> Result<(), Unlisted> {
    let mut cursor = Some(0);
    while let Some(at) = cursor.filter(|at| *at < text.len()) {
        let (key, after_key) = dequoted_step(text, at).ok_or(Unlisted::GitRefuses)?;
        cursor = after_key;
        match after_key.map(|at| text[at]) {
            None => settings.push(old_style_setting(&key)?),
            Some(byte) if is_git_space(byte) => settings.push(old_style_setting(&key)?),
            Some(b'=') => {
                let value_at = after_key.unwrap_or_default() + 1;
                let value = match text.get(value_at) {
                    Some(b'\'') => {
                        let (value, after_value) = dequoted_step(text, value_at).ok_or(Unlisted::GitRefuses)?;
                        if after_value.is_some_and(|at| !is_git_space(text[at])) {
                            return Err(Unlisted::GitRefuses);
                        }
                        cursor = after_value;
                        Some(value)
                    }
                    None => {
                        cursor = Some(value_at);
                        None
                    }
                    Some(byte) if is_git_space(*byte) => {
                        cursor = Some(value_at);
                        None
                    }
                    Some(_) => return Err(Unlisted::GitRefuses),
                };
                settings.push(setting(&key, value.as_deref())?);
            }
            Some(_) => return Err(Unlisted::GitRefuses),
        }
        if let Some(at) = cursor {
            cursor = Some(text[at..].iter().position(|byte| !is_git_space(*byte)).map_or(text.len(), |skipped| at + skipped));
        }
    }
    Ok(())
}

/// One old-style `key=value` entry.
fn old_style_setting(entry: &[u8]) -> Result<EnvironmentSetting, Unlisted> {
    let (key, value) = match entry.iter().position(|byte| *byte == b'=') {
        Some(at) => (&entry[..at], Some(&entry[at + 1..])),
        None => (entry, None),
    };
    setting(key, value)
}

/// Make one setting as `config_parse_pair` does (config.c lines 623-641): an empty key or one
/// `git_config_parse_key` refuses stops git. Takes the key and the value. Returns the setting.
fn setting(key: &[u8], value: Option<&[u8]>) -> Result<EnvironmentSetting, Unlisted> {
    let key = canonical_key(key).ok_or(Unlisted::GitRefuses)?;
    Ok(EnvironmentSetting { key, value: value.map(<[u8]>::to_vec) })
}

/// A key in git's canonical form, or none for a key git refuses.
pub fn canonical_key(key: &[u8]) -> Option<Vec<u8>> {
    let last_dot = key.iter().rposition(|byte| *byte == b'.')?;
    if last_dot == 0 || last_dot + 1 == key.len() {
        return None;
    }
    let mut past_section = false;
    let mut canonical = Vec::with_capacity(key.len());
    for (at, &byte) in key.iter().enumerate() {
        past_section |= byte == b'.';
        if !past_section || at > last_dot {
            let key_character = byte.is_ascii_alphanumeric() || byte == b'-';
            if !key_character || (at == last_dot + 1 && !byte.is_ascii_alphabetic()) {
                return None;
            }
            canonical.push(byte.to_ascii_lowercase());
        } else if byte == b'\n' {
            return None;
        } else {
            canonical.push(byte);
        }
    }
    Some(canonical)
}

/// One single-quoted word and where the text goes on after it.
fn dequoted_step(text: &[u8], start: usize) -> Option<(Vec<u8>, Option<usize>)> {
    if text.get(start) != Some(&b'\'') {
        return None;
    }
    let mut word = Vec::new();
    let mut at = start;
    loop {
        at += 1;
        let byte = *text.get(at)?;
        if byte != b'\'' {
            word.push(byte);
            continue;
        }
        at += 1;
        match text.get(at) {
            None => return Some((word, None)),
            Some(b'\\') if text.get(at + 1).is_some_and(|next| matches!(next, b'\'' | b'!')) && text.get(at + 2) == Some(&b'\'') => {
                word.push(text[at + 1]);
                at += 2;
            }
            Some(_) => return Some((word, Some(at))),
        }
    }
}

/// Tell whether a byte is white space to git's own `isspace` (ctype.c): a space, tab, line feed or
/// carriage return. Takes the byte. Returns the answer.
fn is_git_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}
