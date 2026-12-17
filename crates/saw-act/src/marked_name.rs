//! Names an entry beside a location after it, with a mark and the time, as no entry there is named.

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use saw_utils::local_time::utc_stamp;

const MOST_AT_ONE_TIME: usize = 100;

/// Return a free name beside a location: its name, the mark, the second and a count past the first.
pub(crate) fn free_name(path: &Path, mark: &str, utc_microseconds: i128) -> Option<OsString> {
    let parent = path.parent().unwrap_or(path);
    let mut first = path.file_name().unwrap_or_default().to_os_string();
    first.push(mark);
    first.push(utc_stamp(utc_microseconds));
    (1..=MOST_AT_ONE_TIME).find_map(|count| {
        let mut name = first.clone();
        if count > 1 {
            name.push(format!("-{count}"));
        }
        fs::symlink_metadata(parent.join(&name)).is_err().then_some(name)
    })
}
