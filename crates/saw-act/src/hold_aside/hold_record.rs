//! The record of what saw moved aside: each location, where its entry went, and which entry it was.

use std::path::{Path, PathBuf};

use saw_platform::files::{path_of_text, path_text};
use saw_utils::data_value::Value;

use super::Seen;
use crate::change_record::{remember, remembered, write_record};

fn entry(location: &Path, held: &Path, seen: &Seen) -> Value {
    Value::map(vec![
        (Value::plain_text("location"), Value::text(path_text(location))),
        (Value::plain_text("held"), Value::text(path_text(held))),
        (Value::plain_text("device"), Value::Integer(seen.device as i64)),
        (Value::plain_text("inode"), Value::Integer(seen.inode as i64)),
        (Value::plain_text("kind"), Value::Integer(i64::from(seen.kind))),
    ])
}

/// Add what is about to be moved aside to the record, and tell whether it was written.
pub(super) fn note(record: &Path, location: &Path, held: &Path, seen: &Seen) -> bool {
    remember(record, vec![entry(location, held, seen)]).unwrap_or(false)
}

/// Take what was moved aside back out of the record, and tell whether it was written.
pub(super) fn forget(record: &Path, location: &Path, held: &Path, seen: &Seen) -> bool {
    let Ok(Some(entries)) = remembered(record) else { return false };
    let gone = entry(location, held, seen);
    write_record(record, entries.into_iter().filter(|kept| !kept.same_value(&gone)).collect())
}

fn number(entry: &Value, key: &str) -> Option<i64> {
    match entry.get(key)? {
        Value::Integer(number) => Some(number),
        _ => None,
    }
}

/// List what the record says saw moved aside from a location, in the order it was moved, or none for
/// a record that cannot be read.
pub(super) fn held_from(record: &Path, location: &Path) -> Option<Vec<(PathBuf, Seen)>> {
    let entries = remembered(record).ok()??;
    let location = path_text(location).code_points();
    let ours = entries.iter().filter(|entry| entry.get("location").and_then(|named| named.to_surrogate_text()).is_some_and(|named| named.code_points() == location));
    Some(
        ours.filter_map(|entry| {
            let held = path_of_text(&entry.get("held")?.to_surrogate_text()?)?;
            let seen = Seen { device: number(entry, "device")? as u64, inode: number(entry, "inode")? as u64, kind: u32::try_from(number(entry, "kind")?).ok()?, changed: 0 };
            Some((held, seen))
        })
        .collect(),
    )
}
