//! The named reasons the archive reader refuses an archive or an entry.

use std::{fmt, io};

/// Why an archive, or one of its entries, was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveError {
    /// No end-of-central-directory record ends the source.
    NotAnArchive,
    /// Bytes follow the end record's comment.
    TrailingData,
    /// The end records or an entry describe more than one disk.
    SpansDisks,
    /// The ZIP64 end records are misplaced or disagree with each other.
    CorruptZip64EndRecord,
    /// The central directory does not end where the end records say it does.
    DirectoryMisplaced,
    /// The central directory is truncated, carries a bad signature, or holds a different number of
    /// entries than the end record counts.
    CorruptDirectory,
    /// An extra field overruns its entry, or a ZIP64 field lacks a value its entry defers to it.
    CorruptExtraField,
    /// An entry needs a newer ZIP version to extract than this reader knows.
    UnsupportedVersion,
    /// An entry, or the central directory, is encrypted.
    Encrypted,
    /// An entry holds compressed patch data.
    PatchedData,
    /// An entry uses a compression method other than stored or deflate, with that method's number.
    UnsupportedCompression(u16),
    /// An entry's name is not valid UTF-8, is not ASCII without the UTF-8 flag, holds a NUL, or
    /// comes from a Unicode path field.
    UnrepresentableName,
    /// Two entries carry the same name.
    DuplicateName,
    /// Two entries share bytes, or an entry runs into the central directory.
    OverlappingEntries,
    /// An entry's local header is truncated or carries a bad signature.
    CorruptLocalHeader,
    /// An entry's local header names a different file than the central directory.
    NameMismatch,
    /// An entry's local header records a different compression method than the central directory.
    MethodMismatch,
    /// An entry's data holds more or fewer bytes than its header records.
    SizeMismatch,
    /// An entry's CRC-32 differs from the one its header records.
    ChecksumMismatch,
    /// An entry's deflate stream is corrupt.
    CorruptDeflate,
    /// The archive has no entry at the asked position.
    NoSuchEntry,
    /// The source failed to read or seek, with the kind of failure.
    SourceUnreadable(io::ErrorKind),
}

impl ArchiveError {
    /// Find the archive error an entry reader's I/O error carries. Takes the I/O error. Returns the
    /// archive error, or `None` for an error the reader did not raise.
    pub fn carried_by(error: &io::Error) -> Option<ArchiveError> {
        error.get_ref()?.downcast_ref::<ArchiveError>().copied()
    }

    /// Wrap the error in an I/O error a `Read` implementation can return. Returns the I/O error.
    pub(crate) fn into_io(self) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, self)
    }

    /// Name the failure of a read or seek on the source. Takes the I/O error and the archive error a
    /// short read stands for. Returns the archive error.
    pub(crate) fn from_source(error: &io::Error, when_short: ArchiveError) -> ArchiveError {
        match error.kind() {
            io::ErrorKind::UnexpectedEof => when_short,
            kind => ArchiveError::SourceUnreadable(kind),
        }
    }
}

impl fmt::Display for ArchiveError {
    /// Write the refusal in a few words.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArchiveError::NotAnArchive => write!(formatter, "not a ZIP archive"),
            ArchiveError::TrailingData => write!(formatter, "data follows the end of the archive"),
            ArchiveError::SpansDisks => write!(formatter, "the archive spans more than one disk"),
            ArchiveError::CorruptZip64EndRecord => write!(formatter, "corrupt ZIP64 end records"),
            ArchiveError::DirectoryMisplaced => write!(formatter, "the central directory is not where the end record places it"),
            ArchiveError::CorruptDirectory => write!(formatter, "corrupt central directory"),
            ArchiveError::CorruptExtraField => write!(formatter, "corrupt extra field"),
            ArchiveError::UnsupportedVersion => write!(formatter, "an entry needs a newer ZIP version"),
            ArchiveError::Encrypted => write!(formatter, "an entry is encrypted"),
            ArchiveError::PatchedData => write!(formatter, "an entry holds compressed patch data"),
            ArchiveError::UnsupportedCompression(method) => write!(formatter, "unsupported compression method {method}"),
            ArchiveError::UnrepresentableName => write!(formatter, "an entry name cannot be represented"),
            ArchiveError::DuplicateName => write!(formatter, "two entries share a name"),
            ArchiveError::OverlappingEntries => write!(formatter, "overlapping entries"),
            ArchiveError::CorruptLocalHeader => write!(formatter, "corrupt local file header"),
            ArchiveError::NameMismatch => write!(formatter, "the local header and the central directory name different files"),
            ArchiveError::MethodMismatch => {
                write!(formatter, "the local header and the central directory record different compression methods")
            }
            ArchiveError::SizeMismatch => write!(formatter, "an entry's size differs from its header"),
            ArchiveError::ChecksumMismatch => write!(formatter, "bad CRC-32"),
            ArchiveError::CorruptDeflate => write!(formatter, "corrupt deflate stream"),
            ArchiveError::NoSuchEntry => write!(formatter, "no such entry"),
            ArchiveError::SourceUnreadable(kind) => write!(formatter, "the archive could not be read: {kind}"),
        }
    }
}

impl std::error::Error for ArchiveError {}
