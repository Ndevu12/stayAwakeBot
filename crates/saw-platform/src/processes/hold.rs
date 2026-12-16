//! Holds a process by a pidfd on Linux: a signal or a wait through it reaches that process and never
//! a later one given its pid.

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[cfg(target_os = "linux")]
use saw_utils::encodings::surrogate_text::SurrogateText;
#[cfg(target_os = "linux")]
use saw_utils::invocation::resolve_invocation;

/// Open a pidfd on a process, none when the system gives none.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn open_pidfd(pid: u32) -> Option<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags and touches no memory.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return None;
    }
    // SAFETY: the kernel just returned this descriptor and nothing else owns it.
    Some(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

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

/// Tell whether a process's arguments hand it code to run.
#[cfg(target_os = "linux")]
pub fn handed_code(argv: &[String]) -> bool {
    let argv: Vec<SurrogateText> = argv.iter().map(SurrogateText::from).collect();
    let invocation = resolve_invocation(&argv);
    !invocation.code_args.is_empty() || invocation.reads_stdin
}
