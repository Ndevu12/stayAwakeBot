//! Holds a process by a pidfd on Linux: a signal or a wait through it reaches that process and never
//! a later one given its pid.

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};


/// Open a pidfd on a process, none when the system gives none.
#[cfg(target_os = "linux")]
pub fn open_pidfd(pid: u32) -> Option<OwnedFd> {
    pidfd_or_error(pid).ok()
}

/// Open a pidfd on a process, giving the system's error number when it gives none.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn pidfd_or_error(pid: u32) -> Result<OwnedFd, i32> {
    // SAFETY: pidfd_open takes a pid and flags and touches no memory.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
    }
    // SAFETY: the kernel just returned this descriptor and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

/// Raise the soft limit on open files to the hard limit, as headroom for holding processes.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn raise_open_file_limit() {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: the record is a local that outlives both calls.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 && limit.rlim_cur < limit.rlim_max {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

/// Leave the open file limit untouched on a system without one.
#[cfg(not(unix))]
pub fn raise_open_file_limit() {}

/// Tell whether the process a pidfd holds still runs, one this account may not signal included.
#[cfg(target_os = "linux")]
pub fn still_running(pidfd: &OwnedFd) -> bool {
    matches!(signal_held(pidfd, 0), Ok(()) | Err(libc::EPERM))
}

/// Send a signal through a pidfd, giving the system's error number when it refuses.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn signal_held(pidfd: &OwnedFd, signal: libc::c_int) -> Result<(), i32> {
    // SAFETY: pidfd_send_signal takes a descriptor this hold owns, a signal number, no info and no flags.
    let sent = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), signal, std::ptr::null::<libc::siginfo_t>(), 0) };
    if sent == 0 { Ok(()) } else { Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)) }
}

/// Wait up to the given milliseconds for the process a pidfd holds to end, telling whether it did.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn ended_within(pidfd: &OwnedFd, milliseconds: i32) -> bool {
    let mut watched = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: the record is a local that outlives the call, and one record is passed.
    let ready = unsafe { libc::poll(&mut watched, 1, milliseconds) };
    ready > 0 && watched.revents & libc::POLLIN != 0
}

/// The proc filesystem's magic number.
#[cfg(target_os = "linux")]
const PROC_SUPER_MAGIC: i64 = 0x9fa0;

/// Tell whether `/proc` is the proc filesystem and names this process as its own: this process's
/// view of the process table. Always true where there is no `/proc` to read.
#[allow(unsafe_code)]
pub fn proc_is_this_processes() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: an all-zero statfs is a valid value of that plain struct.
        let mut found: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: the path is a NUL-terminated literal and the record a local that outlives the call.
        let read = unsafe { libc::statfs(c"/proc".as_ptr(), &mut found) };
        if read != 0 || found.f_type as i64 != PROC_SUPER_MAGIC {
            return false;
        }
        let own = crate::programs::process_id().to_string();
        return std::fs::read_link("/proc/self").is_ok_and(|named| named.as_os_str() == own.as_str());
    }
    #[allow(unreachable_code)]
    true
}

/// Read the pid a pidfd's `fdinfo` entry names.
pub fn fdinfo_pid(text: &str) -> Option<i64> {
    text.lines().find_map(|line| line.strip_prefix("Pid:")).and_then(|value| value.trim().parse().ok())
}

/// Tell whether a pidfd holds the process with the given pid, as its `fdinfo` entry says.
#[cfg(target_os = "linux")]
pub fn pidfd_names(pidfd: &OwnedFd, pid: u32) -> bool {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).unwrap_or_default();
    fdinfo_pid(&text) == Some(i64::from(pid))
}

/// The file time at the start of the epoch saw counts milliseconds from.
const UNIX_EPOCH_AS_FILE_TIME: u64 = 116_444_736_000_000_000;

/// Read a file time as milliseconds from the epoch.
pub fn file_time_as_unix_milliseconds(file_time: u64) -> i64 {
    (file_time as i128 - UNIX_EPOCH_AS_FILE_TIME as i128).div_euclid(10_000) as i64
}

/// Tell whether a handle holds the process a listing read: its creation time, read through the
/// handle, is the start the listing gave.
pub fn creation_confirms(listed_start_ms: i64, created_through_handle_ms: Option<i64>) -> bool {
    created_through_handle_ms == Some(listed_start_ms)
}

/// Act on a process through its hold, refusing a process held by none.
pub fn through_hold<H>(hold: Option<&H>, act: impl FnOnce(&H) -> super::stopping::Outcome) -> super::stopping::Outcome {
    hold.map_or(super::stopping::Outcome::Refused, act)
}

/// Open a handle on a process that can suspend, end and wait for it, and read when it was created.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn open_process_handle(pid: u32) -> Option<(std::os::windows::io::OwnedHandle, i64)> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    let rights = PROCESS_SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME;
    // SAFETY: OpenProcess takes plain values and returns a handle or null.
    let raw = unsafe { OpenProcess(rights, 0, pid) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: the system just returned this handle and nothing else owns it.
    let handle = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw) };
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: the handle is open and the four records are locals that outlive the call.
    let read = unsafe { GetProcessTimes(raw, &mut created, &mut exited, &mut kernel, &mut user) };
    if read == 0 {
        return None;
    }
    let file_time = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    Some((handle, file_time_as_unix_milliseconds(file_time)))
}

/// Wait up to the given milliseconds for the process a handle holds to end, telling whether it did.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn handle_ended_within(handle: &std::os::windows::io::OwnedHandle, milliseconds: u32) -> bool {
    use std::os::windows::io::AsRawHandle;
    // SAFETY: the handle is open for the whole call.
    unsafe { windows_sys::Win32::System::Threading::WaitForSingleObject(handle.as_raw_handle(), milliseconds) == windows_sys::Win32::Foundation::WAIT_OBJECT_0 }
}
