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
