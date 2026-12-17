//! Tells whether a file on disk still has the details the index recorded for it.

use std::collections::BTreeMap;
use std::path::Path;

/// What a comparison with the index's record reads beside the file: whether the executable bit
/// counts, and when the index was written, in nanoseconds.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) struct OnDisk {
    pub(super) executable_bit_counts: bool,
    pub(super) index_written: i128,
}

/// Tell whether a file still has the times, size, inode, kind and executable bit the index
/// recorded, and was written before the index was. No for anything git's record cannot vouch for.
#[cfg(unix)]
pub(super) fn unchanged_since_recorded(path: &Path, recorded: &BTreeMap<String, String>, mode: &[u8], on_disk: &OnDisk) -> bool {
    use std::os::unix::fs::MetadataExt;
    const SYMLINK: &[u8] = b"120000";
    const EXECUTABLE: &[u8] = b"100755";
    let Ok(info) = std::fs::symlink_metadata(path) else { return false };
    if (mode == SYMLINK) != info.file_type().is_symlink() {
        return false;
    }
    if on_disk.executable_bit_counts && mode != SYMLINK && ((info.mode() & 0o100 != 0) != (mode == EXECUTABLE)) {
        return false;
    }
    let mtime = i128::from(info.mtime()) * 1_000_000_000 + i128::from(info.mtime_nsec());
    let ctime = i128::from(info.ctime()) * 1_000_000_000 + i128::from(info.ctime_nsec());
    let field = |name: &str| recorded.get(name).map(String::as_str);
    mtime < on_disk.index_written
        && field("mtime").and_then(nanoseconds) == Some(mtime)
        && field("ctime").and_then(nanoseconds) == Some(ctime)
        && field("size").and_then(|size| size.parse::<u64>().ok()) == Some(info.size() & 0xFFFF_FFFF)
        && field("ino").and_then(|ino| ino.parse::<u64>().ok()) == Some(info.ino() & 0xFFFF_FFFF)
}

/// Tell whether a file still has what the index recorded: never on a system whose file details
/// differ from the ones git records here.
#[cfg(not(unix))]
pub(super) fn unchanged_since_recorded(_: &Path, _: &BTreeMap<String, String>, _: &[u8], _: &OnDisk) -> bool {
    false
}

#[cfg(unix)]
fn nanoseconds(value: &str) -> Option<i128> {
    let (seconds, fraction) = value.split_once(':').unwrap_or((value, "0"));
    Some(seconds.parse::<i128>().ok()? * 1_000_000_000 + fraction.parse::<i128>().ok()?)
}
