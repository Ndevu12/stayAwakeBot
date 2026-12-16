//! Opens an entry itself on Windows, and tells what a handle holds, lists it and deletes it.

#![allow(unsafe_code)]

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO_EX, FILE_FULL_DIR_INFO, FileAttributeTagInfo, FileDispositionInfoEx, FileFullDirectoryInfo, FileFullDirectoryRestartInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx, SetFileInformationByHandle,
};

use crate::sandbox::write::one_volume::EntryFacts;

pub(super) const FILE_READ_DATA: u32 = 0x0001;
const FILE_LIST_DIRECTORY: u32 = 0x0001;
pub(super) const FILE_READ_ATTRIBUTES: u32 = 0x0080;
pub(super) const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
pub(super) const DELETE: u32 = 0x0001_0000;
pub(super) const READ_CONTROL: u32 = 0x0002_0000;
pub(super) const SYNCHRONIZE: u32 = 0x0010_0000;
pub(super) const GENERIC_READ: u32 = 0x8000_0000;
/// The rights a folder is held with: list it, read its attributes and its permissions.
pub(super) const HOLD_A_FOLDER: u32 = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
pub(super) const FILE_SHARE_READ: u32 = 0x0001;
/// Others may read and write it while it is open, but not rename or delete it.
pub(super) const OTHERS_MAY_READ_AND_WRITE: u32 = 0x0001 | 0x0002;
pub(super) const OTHERS_MAY_DO_ANYTHING: u32 = 0x0001 | 0x0002 | 0x0004;
pub(super) const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// Open the entry at the name itself, a folder or a link, never what a link points to.
pub(super) const ENTRY_ITSELF: u32 = 0x0200_0000 | FILE_FLAG_OPEN_REPARSE_POINT;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// Open an entry with the given rights, sharing and flags. It must exist.
pub(super) fn open_entry(path: &Path, access: u32, sharing: u32, flags: u32) -> io::Result<File> {
    OpenOptions::new().access_mode(access).share_mode(sharing).custom_flags(flags).open(path)
}

/// Tell what an open entry is: its volume, its number there, and whether it is a link or a folder.
pub(super) fn facts_of(held: &File) -> io::Result<EntryFacts> {
    // SAFETY: an all-zero record is a valid value of that plain struct.
    let mut found: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open and `found` is a local the call fills.
    if unsafe { GetFileInformationByHandle(held.as_raw_handle(), &mut found) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(EntryFacts {
        volume: u64::from(found.dwVolumeSerialNumber),
        index: (u64::from(found.nFileIndexHigh) << 32) | u64::from(found.nFileIndexLow),
        is_link: found.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        is_folder: found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
    })
}

/// Look at an entry itself, the link or junction and not what it points to.
pub(super) fn look_at(path: &Path) -> io::Result<EntryFacts> {
    facts_of(&open_entry(path, FILE_READ_ATTRIBUTES, OTHERS_MAY_DO_ANYTHING, ENTRY_ITSELF)?)
}

/// Tell whether an open entry is a symbolic link, not a junction or another kind of reparse point.
pub(super) fn is_symbolic_link(held: &File) -> io::Result<bool> {
    // SAFETY: an all-zero record is a valid value of that plain struct.
    let mut tag: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open and `tag` is a local of the size given.
    if unsafe { GetFileInformationByHandleEx(held.as_raw_handle(), FileAttributeTagInfo, (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && tag.ReparseTag == IO_REPARSE_TAG_SYMLINK)
}

/// Delete the entry a handle holds, opened with the right to delete, and its name at once, even when
/// it is marked read-only.
pub(super) fn delete_held(held: &File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO_EX { Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE };
    // SAFETY: the handle is open and the record is a local of the size given.
    if unsafe { SetFileInformationByHandle(held.as_raw_handle(), FileDispositionInfoEx, (&disposition as *const FILE_DISPOSITION_INFO_EX).cast(), size_of::<FILE_DISPOSITION_INFO_EX>() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// List a held folder's entries through its own handle, from the first each time.
pub(super) fn names_of(held: &File) -> io::Result<Vec<OsString>> {
    let mut buffer = vec![0u64; 8192];
    let mut names = Vec::new();
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: the handle is open and the buffer is a local of the size given.
        if unsafe { GetFileInformationByHandleEx(held.as_raw_handle(), class, buffer.as_mut_ptr().cast(), (buffer.len() * 8) as u32) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                return Ok(names);
            }
            return Err(error);
        }
        class = FileFullDirectoryInfo;
        let start = buffer.as_ptr().cast::<u8>();
        let mut offset = 0usize;
        loop {
            // SAFETY: the system wrote whole records into the buffer, each at the offset named by the
            // record ahead of it, and the header at `offset` lies inside it.
            let entry = unsafe { std::ptr::read_unaligned(start.add(offset).cast::<FILE_FULL_DIR_INFO>()) };
            let length = entry.FileNameLength as usize;
            let mut name = vec![0u16; length / 2];
            // SAFETY: the record's name of `length` bytes follows its header inside the buffer.
            unsafe { std::ptr::copy_nonoverlapping(start.add(offset + std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName)), name.as_mut_ptr().cast::<u8>(), length) };
            let name = OsString::from_wide(&name);
            if name != "." && name != ".." {
                names.push(name);
            }
            if entry.NextEntryOffset == 0 {
                break;
            }
            offset += entry.NextEntryOffset as usize;
        }
    }
}
