//! Copies what an update writes out of git, the bytes as they land in the operator's folder.

mod as_written;
mod copies;
mod stored;

pub use as_written::bytes_as_written;
pub use copies::{BlobCopies, copy_out, copy_out_as_written, copy_out_files, hex_sha256, native, windows_can_hold};
pub use stored::{FILE_AND_LINK_MODES, changes_between, file_entries, read_blobs};
