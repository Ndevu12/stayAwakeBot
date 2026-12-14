//! Checks the entries' layout: no two share a name or a local header, and each entry learns the
//! offset its bytes may not pass.

use std::collections::HashSet;

use super::entry::ArchiveEntry;
use super::error::ArchiveError;

/// Refuse duplicate names and shared or out-of-place local headers, and set each entry's data
/// limit. Takes the entries and the central directory's offset.
pub(crate) fn assign_data_limits(entries: &mut [ArchiveEntry], directory_offset: u64) -> Result<(), ArchiveError> {
    let mut names = HashSet::new();
    if !entries.iter().all(|entry| names.insert(entry.name.as_str())) {
        return Err(ArchiveError::DuplicateName);
    }
    let mut by_offset: Vec<usize> = (0..entries.len()).collect();
    by_offset.sort_by_key(|&index| entries[index].local_header_offset);
    let mut limit = directory_offset;
    for &index in by_offset.iter().rev() {
        let entry = &mut entries[index];
        if entry.local_header_offset >= limit {
            return Err(ArchiveError::OverlappingEntries);
        }
        entry.data_limit = limit;
        limit = entry.local_header_offset;
    }
    Ok(())
}
