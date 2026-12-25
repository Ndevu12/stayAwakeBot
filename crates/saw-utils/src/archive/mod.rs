//! Reads a ZIP archive narrowly: stored and deflated entries, ZIP64 included, on a single disk.
//! Any other archive or entry is refused with a named [`ArchiveError`], never read in part. The
//! reader takes a `Read + Seek` source and streams each entry, checking its size and CRC-32.

mod central_directory;
mod end_record;
mod entry;
mod entry_stream;
mod error;
mod extra_fields;
mod fields;
mod layout;
mod local_header;

use std::io::{Read, Seek};

pub use entry::{ArchiveEntry, Compression};
pub use entry_stream::EntryReader;
pub use error::ArchiveError;

/// An open archive: its source and the entries its central directory lists.
pub struct Archive<R> {
    source: R,
    entries: Vec<ArchiveEntry>,
}

impl<R: Read + Seek> Archive<R> {
    /// Read the archive's end records and central directory, refusing any entry outside the narrow
    /// set. Takes the source. Returns the archive.
    pub fn open(mut source: R) -> Result<Archive<R>, ArchiveError> {
        let placement = end_record::locate_directory(&mut source)?;
        let mut entries = central_directory::read_entries(&mut source, &placement)?;
        layout::assign_data_limits(&mut entries, placement.offset)?;
        Ok(Archive { source, entries })
    }

    /// Give the archive's entries. Returns them in central directory order.
    pub fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    /// Open one entry for reading. Takes the entry's position in [`Archive::entries`]. Returns a
    /// reader of the entry's bytes.
    pub fn open_entry(&mut self, index: usize) -> Result<EntryReader<'_, R>, ArchiveError> {
        let entry = self.entries.get(index).ok_or(ArchiveError::NoSuchEntry)?;
        local_header::seek_to_entry_data(&mut self.source, entry)?;
        Ok(EntryReader::new(&mut self.source, entry))
    }
}
