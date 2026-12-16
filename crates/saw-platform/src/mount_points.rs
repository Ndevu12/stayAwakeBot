//! Reads the mount points this process can see from Linux's mount table.

use std::collections::BTreeSet;
use std::path::PathBuf;

/// Return every mount point this process can see. None where the system does not list them or the
/// table cannot be read.
pub fn mount_points() -> BTreeSet<PathBuf> {
    if !cfg!(target_os = "linux") {
        return BTreeSet::new();
    }
    std::fs::read("/proc/self/mountinfo").map(|table| mount_points_in(&table)).unwrap_or_default()
}

/// Return the mount points a mount table lists: each line's fifth field, its octal escapes undone.
/// Fields are split at the spaces the kernel writes, and at nothing else.
pub fn mount_points_in(table: &[u8]) -> BTreeSet<PathBuf> {
    table
        .split(|&byte| byte == b'\n')
        .filter_map(|line| line.split(|&byte| byte == b' ').filter(|field| !field.is_empty()).nth(4))
        .map(|field| path_of(&unescaped(field)))
        .collect()
}

fn unescaped(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut at = 0;
    while at < field.len() {
        let digits = field.get(at + 1..at + 4).filter(|d| field[at] == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)));
        let value = digits.map(|d| d.iter().fold(0u32, |sum, c| sum * 8 + u32::from(c - b'0')));
        match value.and_then(|v| u8::try_from(v).ok()) {
            Some(byte) => {
                out.push(byte);
                at += 4;
            }
            None => {
                out.push(field[at]);
                at += 1;
            }
        }
    }
    out
}

#[cfg(unix)]
fn path_of(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn path_of(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}
