//! Names the mount a folder held open is on, where the system gives each mount an identity.

/// The identity of the mount an open folder is on, or none where the system does not name it.
#[cfg(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")))]
#[allow(unsafe_code)]
pub(super) fn mount_id(fd: libc::c_int) -> Option<u64> {
    const STX_MNT_ID: libc::c_uint = 0x0000_1000;
    // SAFETY: an all-zero statx is a valid value of that plain struct.
    let mut found: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: the empty name is NUL-terminated, `fd` is open and `found` is a local the call fills.
    let answered = unsafe { libc::statx(fd, c"".as_ptr(), libc::AT_EMPTY_PATH, STX_MNT_ID, &mut found) } == 0;
    (answered && found.stx_mask & STX_MNT_ID != 0).then_some(found.stx_mnt_id)
}

/// The identity of the mount an open folder is on, or none where the system does not name it.
#[cfg(not(all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))))]
pub(super) fn mount_id(_fd: libc::c_int) -> Option<u64> {
    None
}
