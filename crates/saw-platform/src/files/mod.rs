//! Reads files and walks folders.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

mod access;
mod ancestors;
mod disk;
mod error_names;
mod error_reason;
mod execute_access;
pub mod free_space;
pub mod memory_backed;
mod glob;
mod links;
#[cfg(any(unix, windows))]
mod links_on_the_way;
mod missing_folders;
#[cfg(any(unix, windows))]
mod marked_beside;
mod path_glob;
mod path_forms;
mod permission_bits;
pub mod presence;
pub mod storage_reads;
mod same_place;
#[cfg(any(unix, windows))]
mod stands_in;
mod spelling;
#[cfg(any(unix, windows))]
pub mod sighting;
mod top_down;
pub mod turns;
mod walk;
mod windows;
mod write_target;
#[cfg(any(unix, windows))]
mod path_text;
#[cfg(any(unix, windows))]
pub mod exact_paths;

pub use access::user_may_write;
pub use ancestors::trusted_ancestor;
pub use disk::{Disk, LocalDisk};
pub use error_names::error_kind_name;
pub use error_reason::error_reason;
pub use execute_access::may_execute;
pub use glob::glob;
#[cfg(any(unix, windows))]
pub use marked_beside::marked_beside;
pub use path_glob::{glob_under, glob_under_noting_named_unlistable};
pub use path_forms::{file_name_lossy, path_of_bytes, path_of_bytes_lossy};
pub use permission_bits::permission_bits;
pub use same_place::{same_file, same_place};
pub use links::put_link;
#[cfg(any(unix, windows))]
pub use links_on_the_way::{WayFollowed, links_on_the_way, way_to};
pub use missing_folders::{with_every_folder_there, with_its_folder_there};
pub use spelling::{SpelledOnDisk, answers_in_other_letters};
#[cfg(any(unix, windows))]
pub use stands_in::{StandsIn, Tracked, Way};
pub use top_down::{walk_folders, walk_tree};
pub use walk::{relative_or_whole, walk, walk_by_path, LinkMet, Walk};
pub use windows::{each_window, windows, Window};
pub use write_target::{is_reached_directly, is_safe_write_target, passes_through_a_link};
#[cfg(any(unix, windows))]
pub use path_text::{path_of_text, path_of_value, path_text, path_value};

/// Whether a read follows a link at the path's own name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follow {
    Links,
    NoLinks,
}

/// The identity of a file on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub device: u64,
    pub inode: u64,
}

/// Why a file was not read.
#[derive(Debug)]
pub enum ReadError {
    /// The path names something other than a regular file.
    NotRegular,
    /// The file is larger than the limit.
    TooLarge(u64),
    /// The file is not the one first found there.
    Replaced,
    /// The file could not be opened or read.
    Unreadable(io::Error),
}

impl ReadError {
    /// Tell whether the path leads to no file at all.
    pub fn leads_to_no_file(&self) -> bool {
        match self {
            ReadError::NotRegular => true,
            ReadError::Unreadable(error) => matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::InvalidFilename) || is_link_refused(error),
            ReadError::TooLarge(_) | ReadError::Replaced => false,
        }
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::NotRegular => write!(f, "not a regular file"),
            ReadError::TooLarge(size) => write!(f, "{size} bytes, over the limit"),
            ReadError::Replaced => write!(f, "replaced since it was found"),
            ReadError::Unreadable(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ReadError {}

/// Return the identity of the file at a path. Takes the path and whether to follow a link there.
/// Returns the identity, or why it could not be read.
#[cfg(unix)]
pub fn identity(path: &Path, follow: Follow) -> io::Result<FileId> {
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    let found = match follow {
        Follow::Links => fs::metadata(path)?,
        Follow::NoLinks => fs::symlink_metadata(path)?,
    };
    Ok(FileId { device: found.dev(), inode: found.ino() })
}

/// Open a file or folder only to look at it, a link itself when links are not followed.
#[cfg(windows)]
fn opened_to_look_at(path: &Path, follow: Follow) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
    if follow == Follow::NoLinks {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    OpenOptions::new().access_mode(0).custom_flags(flags).open(path)
}

/// Return the identity of the file at a path, or why it could not be read.
#[cfg(windows)]
pub fn identity(path: &Path, follow: Follow) -> io::Result<FileId> {
    id_of_file(&opened_to_look_at(path, follow)?)
}

/// Name the directory entry at a path. Takes the path. Returns its identity, or None when it cannot
/// be read or names no real entry.
pub fn entry_id(path: &Path) -> Option<(u64, u64)> {
    identity(path, Follow::NoLinks).ok().filter(|found| found.inode != 0).map(|found: FileId| (found.device, found.inode))
}

#[cfg(unix)]
fn id_of_file(file: &File) -> io::Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    let found = file.metadata()?;
    Ok(FileId { device: found.dev(), inode: found.ino() })
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn id_of_file(file: &File) -> io::Result<FileId> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value of that plain struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open for the whole call and `info` is a local the call fills.
    let filled = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if filled == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok(FileId { device: u64::from(info.dwVolumeSerialNumber), inode: index })
}

/// Open a regular file for reading without waiting on anything that is not one. Takes the path,
/// whether to follow a link at its name, and the file it must be, when given. Returns the open
/// file and its size, or why it was not opened.
pub fn open_regular(path: &Path, follow: Follow, same_as: Option<FileId>) -> Result<(File, u64), ReadError> {
    let mut options = OpenOptions::new();
    options.read(true);
    set_open_flags(&mut options, follow);
    let file = options.open(path).map_err(|error| if follow == Follow::NoLinks && is_link_refused(&error) { ReadError::NotRegular } else { ReadError::Unreadable(error) })?;
    let found = file.metadata().map_err(ReadError::Unreadable)?;
    if !found.is_file() {
        return Err(ReadError::NotRegular);
    }
    if let Some(expected) = same_as
        && id_of_file(&file).map_err(ReadError::Unreadable)? != expected
    {
        return Err(ReadError::Replaced);
    }
    Ok((file, found.len()))
}

#[cfg(unix)]
fn set_open_flags(options: &mut OpenOptions, follow: Follow) {
    use std::os::unix::fs::OpenOptionsExt;
    let no_follow = if follow == Follow::NoLinks { libc::O_NOFOLLOW } else { 0 };
    options.custom_flags(libc::O_NONBLOCK | no_follow);
}

#[cfg(windows)]
fn set_open_flags(options: &mut OpenOptions, follow: Follow) {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    if follow == Follow::NoLinks {
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

#[cfg(not(any(unix, windows)))]
fn set_open_flags(_options: &mut OpenOptions, _follow: Follow) {}

#[cfg(unix)]
fn is_link_refused(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ELOOP)
}

#[cfg(not(unix))]
fn is_link_refused(_error: &io::Error) -> bool {
    false
}

/// Read a regular file without waiting on anything that is not one. Takes the path, the most
/// bytes to accept, whether to follow a link at its name, and the file it must be, when given.
/// Returns the bytes, or why they were not read.
pub fn read_regular(path: &Path, limit: u64, follow: Follow, same_as: Option<FileId>) -> Result<Vec<u8>, ReadError> {
    let (file, size) = open_regular(path, follow, same_as)?;
    if size > limit {
        return Err(ReadError::TooLarge(size));
    }
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(ReadError::Unreadable)?;
    Ok(bytes)
}

/// Read the start and the end of a regular file. Takes the path, how many bytes of each, and
/// whether to follow a link at its name. Returns the head and the tail, or why they were not read.
pub fn head_and_tail(path: &Path, half: u64, follow: Follow) -> Result<(Vec<u8>, Vec<u8>), ReadError> {
    let (mut file, _) = open_regular(path, follow, None)?;
    let mut head = Vec::new();
    (&mut file).take(half).read_to_end(&mut head).map_err(ReadError::Unreadable)?;
    let offset = i64::try_from(half).map_err(|_| ReadError::TooLarge(half))?;
    if file.seek(SeekFrom::End(-offset)).is_err() {
        file.seek(SeekFrom::Start(0)).map_err(ReadError::Unreadable)?;
    }
    let mut tail = Vec::new();
    file.take(half).read_to_end(&mut tail).map_err(ReadError::Unreadable)?;
    Ok((head, tail))
}
