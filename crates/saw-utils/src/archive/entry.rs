//! One entry in the form the central directory records, and the entry names the reader can
//! represent.

use super::error::ArchiveError;

/// How an entry's bytes are held in the archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// The bytes are held as they are.
    Stored,
    /// The bytes are held in a raw deflate stream.
    Deflated,
}

impl Compression {
    /// Name the compression of a ZIP method number. Takes the number. Returns the compression.
    pub(crate) fn from_method(method: u16) -> Result<Compression, ArchiveError> {
        match method {
            0 => Ok(Compression::Stored),
            8 => Ok(Compression::Deflated),
            other => Err(ArchiveError::UnsupportedCompression(other)),
        }
    }

    /// Give the ZIP method number of the compression. Returns the number.
    pub(crate) fn method(self) -> u16 {
        match self {
            Compression::Stored => 0,
            Compression::Deflated => 8,
        }
    }
}

/// One entry of an archive, as its central directory records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub(crate) name: String,
    pub(crate) compression: Compression,
    pub(crate) checksum: u32,
    pub(crate) compressed_size: u64,
    pub(crate) uncompressed_size: u64,
    pub(crate) local_header_offset: u64,
    /// The offset the entry's bytes may not pass: the next entry's local header, or the central
    /// directory.
    pub(crate) data_limit: u64,
}

impl ArchiveEntry {
    /// Give the entry's name. Returns the name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Give how the entry's bytes are held. Returns the compression.
    pub fn compression(&self) -> Compression {
        self.compression
    }

    /// Give the size the entry's bytes have once read. Returns the size in bytes.
    pub fn uncompressed_size(&self) -> u64 {
        self.uncompressed_size
    }
}

/// Decode an entry name: UTF-8 under the UTF-8 flag, else ASCII. Takes the raw name and whether the
/// UTF-8 flag is set. Returns the name.
pub(crate) fn decoded_name(raw_name: Vec<u8>, utf8_flag: bool) -> Result<String, ArchiveError> {
    if !utf8_flag && !raw_name.is_ascii() {
        return Err(ArchiveError::UnrepresentableName);
    }
    let name = String::from_utf8(raw_name).map_err(|_| ArchiveError::UnrepresentableName)?;
    if name.contains('\0') {
        return Err(ArchiveError::UnrepresentableName);
    }
    Ok(name)
}
