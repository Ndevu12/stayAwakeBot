//! Names the mount a folder held open is on: from `statx`, or else from the descriptor's own entry
//! under `/proc/self/fdinfo`.

/// Which ways of naming a folder's mount a removal may use. A test turns one off to stand for a
/// system that refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountIdReaders {
    pub statx: bool,
    pub fdinfo: bool,
}

impl MountIdReaders {
    /// Every way this system offers.
    pub const ALL: MountIdReaders = MountIdReaders { statx: true, fdinfo: true };
}

/// The identity of the mount an open folder is on, or none when no allowed reader names it.
pub(super) fn mount_id(fd: libc::c_int, readers: MountIdReaders) -> Option<u64> {
    let from_statx = if readers.statx { statx_mount_id(fd) } else { None };
    from_statx.or_else(|| if readers.fdinfo { fdinfo_mount_id(fd) } else { None })
}

/// Whether this system gives each mount an identity, without which a removal is refused.
pub(super) const MOUNTS_ARE_NAMED: bool = cfg!(target_os = "linux");

#[cfg(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")))]
#[allow(unsafe_code)]
fn statx_mount_id(fd: libc::c_int) -> Option<u64> {
    const STX_MNT_ID: libc::c_uint = 0x0000_1000;
    // SAFETY: an all-zero statx is a valid value of that plain struct.
    let mut found: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: the empty name is NUL-terminated, `fd` is open and `found` is a local the call fills.
    let answered = unsafe { libc::statx(fd, c"".as_ptr(), libc::AT_EMPTY_PATH, STX_MNT_ID, &mut found) } == 0;
    (answered && found.stx_mask & STX_MNT_ID != 0).then_some(found.stx_mnt_id)
}

#[cfg(not(all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))))]
fn statx_mount_id(_fd: libc::c_int) -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn fdinfo_mount_id(fd: libc::c_int) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
    text.lines().find_map(|line| line.strip_prefix("mnt_id:")).and_then(|value| value.trim().parse().ok())
}

#[cfg(not(target_os = "linux"))]
fn fdinfo_mount_id(_fd: libc::c_int) -> Option<u64> {
    None
}
