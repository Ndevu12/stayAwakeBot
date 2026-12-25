//! Reads owners and permissions lists from Windows itself.

#![allow(unsafe_code)]

use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetTokenInformation, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, SetFileAttributesW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::access_list::{self, AccessEntry};
use crate::os_text::wide_nul_ended;

pub(super) fn clear_read_only(path: &str) {
    let name = wide_nul_ended(path);
    // SAFETY: `name` is NUL-terminated and outlives the call.
    unsafe { SetFileAttributesW(name.as_ptr(), FILE_ATTRIBUTE_DIRECTORY) };
}

fn sid_text(sid: PSID) -> Option<String> {
    let mut rendered: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` points at a valid SID for the duration of the call.
    if unsafe { ConvertSidToStringSidW(sid, &mut rendered) } == 0 || rendered.is_null() {
        return None;
    }
    let mut length = 0;
    // SAFETY: the string ends with a NUL inside its allocation.
    while unsafe { *rendered.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units were read above from this string.
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(rendered, length) });
    // SAFETY: the string came from ConvertSidToStringSidW and is freed once.
    unsafe { LocalFree(rendered.cast()) };
    Some(text)
}

/// This process's token, open for reading and closed once when dropped.
struct ProcessToken(HANDLE);

impl ProcessToken {
    fn open() -> Option<ProcessToken> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the token is a local that receives the handle.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0;
        opened.then_some(ProcessToken(token))
    }
}

impl Drop for ProcessToken {
    fn drop(&mut self) {
        // SAFETY: the token is open and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

pub(super) fn current_sid() -> Option<String> {
    let token = ProcessToken::open()?;
    let mut needed = 0u32;
    // SAFETY: a null buffer with a zero length asks only for the size.
    unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer is a local at least `needed` bytes long.
    let read = needed > 0 && unsafe { GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast(), needed, &mut needed) } != 0;
    if !read {
        return None;
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER.
    sid_text(unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid })
}

pub(super) fn elevated() -> bool {
    let Some(token) = ProcessToken::open() else { return false };
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let (size, mut written) = (std::mem::size_of::<TOKEN_ELEVATION>() as u32, 0u32);
    // SAFETY: the token is open and `elevation` is a local of the size given.
    let read = unsafe { GetTokenInformation(token.0, TokenElevation, (&raw mut elevation).cast(), size, &mut written) } != 0;
    read && elevation.TokenIsElevated != 0
}

/// A security descriptor Windows allocated, freed once when dropped.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the descriptor came from a security-info call and is freed once.
            unsafe { LocalFree(self.0) };
        }
    }
}

const READ_CONTROL: u32 = 0x0002_0000;
const OTHERS_MAY_DO_ANYTHING: u32 = 0x0001 | 0x0002 | 0x0004;
/// Open the entry at the name itself, a folder or a link, never what a link points to.
const ENTRY_ITSELF: u32 = 0x0200_0000 | 0x0020_0000;

/// An entry named by its path, a link at the name read itself, or an entry held open.
enum Object<'a> {
    Named(&'a Path),
    Held(HANDLE),
}

/// Read an object's owner and permissions list. Both point into the descriptor returned with them.
fn security_of(object: Object<'_>, wanted: OBJECT_SECURITY_INFORMATION) -> Option<(PSID, *mut ACL, Descriptor)> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let (no_group, no_audit_list) = (std::ptr::null_mut(), std::ptr::null_mut());
    let status = match object {
        Object::Named(path) => {
            let itself = OpenOptions::new().access_mode(READ_CONTROL).share_mode(OTHERS_MAY_DO_ANYTHING).custom_flags(ENTRY_ITSELF).open(path).ok()?;
            // SAFETY: the handle is open for the call and the out-pointers are locals.
            unsafe { GetSecurityInfo(itself.as_raw_handle(), SE_FILE_OBJECT, wanted, &mut owner, no_group, &mut dacl, no_audit_list, &mut descriptor) }
        }
        // SAFETY: the handle is open for the call and the out-pointers are locals.
        Object::Held(handle) => unsafe { GetSecurityInfo(handle, SE_FILE_OBJECT, wanted, &mut owner, no_group, &mut dacl, no_audit_list, &mut descriptor) },
    };
    let descriptor = Descriptor(descriptor);
    (status == 0).then_some((owner, dacl, descriptor))
}

fn owner_of(object: Object<'_>) -> Option<String> {
    let (owner, _, _descriptor) = security_of(object, OWNER_SECURITY_INFORMATION)?;
    if owner.is_null() { None } else { sid_text(owner) }
}

fn access_list_of(object: Object<'_>) -> Option<Vec<Option<AccessEntry>>> {
    let (_, dacl, _descriptor) = security_of(object, DACL_SECURITY_INFORMATION)?;
    if dacl.is_null() { None } else { entries_of(dacl) }
}

pub(super) fn owner_sid(path: &Path) -> Option<String> {
    owner_of(Object::Named(path))
}

pub(super) fn held_owner_sid(handle: HANDLE) -> Option<String> {
    owner_of(Object::Held(handle))
}

pub(super) fn named_access_list(path: &Path) -> Option<Vec<Option<AccessEntry>>> {
    access_list_of(Object::Named(path))
}

pub(super) fn held_access_list(handle: HANDLE) -> Option<Vec<Option<AccessEntry>>> {
    access_list_of(Object::Held(handle))
}

/// Read one entry from the list's bytes where it starts, none when it does not fit inside them.
fn entry_at(rest: &[u8]) -> Option<AccessEntry> {
    let header = rest.get(..4)?;
    let (kind, flags, length) = (header[0], header[1], usize::from(u16::from_le_bytes([header[2], header[3]])));
    let entry = rest.get(..length).filter(|entry| entry.len() >= 8)?;
    let rights = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
    let names_its_sid_at_8 = kind == access_list::ALLOWED || kind == access_list::DENIED;
    let account = if names_its_sid_at_8 { sid_in(&entry[8..]) } else { None };
    Some(AccessEntry { kind, flags, rights, account })
}

/// Read a SID as text from an entry's bytes, none when its sub-authorities run past them.
fn sid_in(bytes: &[u8]) -> Option<String> {
    let length = 8 + 4 * usize::from(*bytes.get(1)?);
    let sid = bytes.get(..length)?;
    // The SID's revision, count, authority and every sub-authority lie inside `sid`.
    sid_text(sid.as_ptr() as PSID)
}

/// Read every entry of a permissions list, none for an entry that cannot be read.
fn entries_of(dacl: *mut ACL) -> Option<Vec<Option<AccessEntry>>> {
    // SAFETY: an all-zero size record is a valid value of that plain struct.
    let mut size: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `dacl` is valid while its descriptor is held and `size` is a local.
    if unsafe { GetAclInformation(dacl, (&mut size as *mut ACL_SIZE_INFORMATION).cast(), std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32, AclSizeInformation) } == 0 {
        return None;
    }
    // SAFETY: the list lives in its descriptor, held by the caller for this call, and its first
    // AclBytesInUse bytes hold its header and every entry. Each read below is checked against them.
    let list = unsafe { std::slice::from_raw_parts(dacl as *const u8, size.AclBytesInUse as usize) };
    let mut entries = Vec::with_capacity(size.AceCount as usize);
    for index in 0..size.AceCount {
        let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `dacl` is valid and `ace` is a local.
        let found = unsafe { GetAce(dacl, index, &mut ace) } != 0 && !ace.is_null();
        let offset = (ace as usize).checked_sub(list.as_ptr() as usize).filter(|_| found);
        entries.push(offset.and_then(|offset| entry_at(list.get(offset..)?)));
    }
    Some(entries)
}
