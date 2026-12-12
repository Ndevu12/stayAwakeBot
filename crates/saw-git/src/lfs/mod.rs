//! Reads Git LFS pointers, and finds the objects a repository keeps for them.

mod pointer;
mod store;

pub use pointer::{NamedObject, is_sha256_ref, size_of};
pub use store::{local_object, store_of};

pub const SPEC_URLS: [&[u8]; 3] = [b"https://git-lfs.github.com/spec/v1", b"https://hawser.github.com/spec/v1", b"http://git-media.io/v/2"];
pub const POINTER_MAX_BYTES: usize = 1024;
const SPEC_NAMES: [&[u8]; 3] = [b"git-lfs", b"hawser", b"git-media"];

/// Tell whether git-lfs trims a character from the ends of a pointer. Takes the character. Returns
/// the answer.
fn trims_as_space(ch: char) -> bool {
    matches!(ch, '\t'..='\r' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

/// Read some bytes as one character. Takes the bytes. Returns the character, or None for bytes
/// holding anything but one whole character.
fn only_char(bytes: &[u8]) -> Option<char> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut chars = text.chars();
    let ch = chars.next()?;
    chars.next().is_none().then_some(ch)
}

/// Trim the white space around stored bytes, reading each whole UTF-8 character at either end.
/// Takes the bytes. Returns them without it.
fn trimmed(data: &[u8]) -> &[u8] {
    let (mut start, mut end) = (0, data.len());
    'front: while start < end {
        for width in 1..=4.min(end - start) {
            if let Some(ch) = only_char(&data[start..start + width]) {
                if trims_as_space(ch) {
                    start += width;
                    continue 'front;
                }
                break 'front;
            }
        }
        break;
    }
    'back: while end > start {
        for width in 1..=4.min(end - start) {
            if let Some(ch) = only_char(&data[end - width..end]) {
                if trims_as_space(ch) {
                    end -= width;
                    continue 'back;
                }
                break 'back;
            }
        }
        break;
    }
    &data[start..end]
}

/// Tell whether bytes name a Git LFS program. Takes the bytes. Returns the answer.
fn names_git_lfs(data: &[u8]) -> bool {
    SPEC_NAMES.iter().any(|name| data.windows(name.len()).any(|window| window == *name))
}

/// Tell whether stored bytes hold a Git LFS pointer and nothing else. Takes the bytes. Returns True
/// when they are a version line, then only the keys a pointer holds.
pub fn only_a_pointer(data: &[u8]) -> bool {
    pointer::fields(data).is_some()
}

/// Read the object Git LFS checks out in place of a stored file. Takes the file's bytes, or its
/// first bytes when there are more than a pointer holds. Returns the object's sha256 id and size,
/// or None when Git LFS checks out the bytes themselves.
pub fn checked_out_object(data: &[u8]) -> Option<NamedObject> {
    let head = &data[..data.len().min(POINTER_MAX_BYTES)];
    if data.is_empty() || !names_git_lfs(head) {
        return None;
    }
    pointer::decoded(trimmed(head))
}

/// Read the object a stored file's Git LFS pointer lines name. Takes the file's bytes, or its first
/// bytes when there are more than a pointer holds. Returns the object's sha256 id and size, or None
/// when it names none.
pub fn named_object(data: &[u8]) -> Option<NamedObject> {
    if data.len() > POINTER_MAX_BYTES {
        return checked_out_object(data);
    }
    if data.is_empty() || !names_git_lfs(data) {
        return None;
    }
    pointer::listed(trimmed(data))
}
