//! Names the mount a folder held open is on: from `statx`, or else from the descriptor's own entry
//! under `/proc/self/fdinfo`, read only from the proc filesystem itself.

use std::path::Path;

/// Where a removal reads a descriptor's fdinfo entry from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdinfoSource<'a> {
    /// Not read at all.
    Off,
    /// `/proc/self/fdinfo`.
    System,
    /// Another folder of fdinfo entries, which a test hands in.
    Folder(&'a Path),
}

/// Which ways of naming a folder's mount a removal may use. A test turns one off, or hands in its
/// own fdinfo, to stand for a system that refuses or misleads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountIdReaders<'a> {
    pub statx: bool,
    pub fdinfo: FdinfoSource<'a>,
}

impl MountIdReaders<'_> {
    /// Every way this system offers.
    pub const ALL: MountIdReaders<'static> = MountIdReaders { statx: true, fdinfo: FdinfoSource::System };
}

/// The identity of the mount an open folder is on, or none when no allowed reader names it.
pub(super) fn mount_id(fd: libc::c_int, readers: MountIdReaders<'_>) -> Option<u64> {
    let from_statx = if readers.statx { statx_mount_id(fd) } else { None };
    from_statx.or_else(|| match readers.fdinfo {
        FdinfoSource::Off => None,
        FdinfoSource::System => fdinfo_mount_id(Path::new("/proc/self/fdinfo"), fd),
        FdinfoSource::Folder(folder) => fdinfo_mount_id(folder, fd),
    })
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

/// The `mnt_id:` line of a descriptor's fdinfo entry, from an entry on the proc filesystem.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn fdinfo_mount_id(folder: &Path, fd: libc::c_int) -> Option<u64> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    const PROC_SUPER_MAGIC: i64 = 0x9fa0;
    let mut entry = std::fs::File::open(folder.join(fd.to_string())).ok()?;
    // SAFETY: an all-zero statfs is a valid value of that plain struct.
    let mut found: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the file's descriptor is open and `found` is a local the call fills.
    if unsafe { libc::fstatfs(entry.as_raw_fd(), &mut found) } != 0 || found.f_type as i64 != PROC_SUPER_MAGIC {
        return None;
    }
    let mut text = String::new();
    entry.read_to_string(&mut text).ok()?;
    text.lines().find_map(|line| line.strip_prefix("mnt_id:")).and_then(|value| value.trim().parse().ok())
}

#[cfg(not(target_os = "linux"))]
fn fdinfo_mount_id(_folder: &Path, _fd: libc::c_int) -> Option<u64> {
    None
}
