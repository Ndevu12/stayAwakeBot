//! Walks an entry's extra fields in the central directory: takes the ZIP64 values the entry defers
//! to, and refuses a Unicode path field.

use super::error::ArchiveError;
use super::fields::{u16_at, u64_at};

const ZIP64_FIELD: u16 = 0x0001;
const UNICODE_PATH_FIELD: u16 = 0x7075;
const DEFERRED_TO_ZIP64: u64 = 0xFFFF_FFFF;
const FIELD_HEADER_SIZE: usize = 4;

/// The sizes and offset an entry records, each either its own value or the ZIP64 marker.
pub(crate) struct RecordedPlacement {
    pub(crate) uncompressed_size: u64,
    pub(crate) compressed_size: u64,
    pub(crate) local_header_offset: u64,
}

/// Apply an entry's extra fields to its recorded placement. Takes the extra fields and the
/// placement to update.
pub(crate) fn apply_extra_fields(extra: &[u8], placement: &mut RecordedPlacement) -> Result<(), ArchiveError> {
    let mut rest = extra;
    while rest.len() >= FIELD_HEADER_SIZE {
        let (kind, length) = (u16_at(rest, 0), usize::from(u16_at(rest, 2)));
        let Some(data) = rest.get(FIELD_HEADER_SIZE..FIELD_HEADER_SIZE + length) else {
            return Err(ArchiveError::CorruptExtraField);
        };
        match kind {
            ZIP64_FIELD => take_zip64_values(data, placement)?,
            UNICODE_PATH_FIELD => return Err(ArchiveError::UnrepresentableName),
            _ => {}
        }
        rest = &rest[FIELD_HEADER_SIZE + length..];
    }
    Ok(())
}

/// Replace each marked value with the next value of a ZIP64 field, in the order the format sets.
/// Takes the field's data and the placement to update.
fn take_zip64_values(data: &[u8], placement: &mut RecordedPlacement) -> Result<(), ArchiveError> {
    let mut values = data.chunks_exact(8).map(|value| u64_at(value, 0));
    for recorded in [&mut placement.uncompressed_size, &mut placement.compressed_size, &mut placement.local_header_offset] {
        if *recorded == DEFERRED_TO_ZIP64 {
            *recorded = values.next().ok_or(ArchiveError::CorruptExtraField)?;
        }
    }
    Ok(())
}
