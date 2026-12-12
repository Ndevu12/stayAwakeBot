//! Names an operating-system error, and says it, as Python does for the exception it raises.

use std::io::{self, ErrorKind};

/// Name an operating-system error as Python names the exception it raises for it. Takes the error.
/// Returns the name.
pub fn python_error_name(error: &io::Error) -> &'static str {
    named_by_number(error).unwrap_or_else(|| named_by_kind(error.kind()))
}

/// Say an operating-system error as Python's `strerror` says it, without its number. Takes the
/// error. Returns the text, the whole error for one the system did not raise.
pub fn python_strerror(error: &io::Error) -> String {
    let shown = error.to_string();
    match error.raw_os_error() {
        Some(number) => shown.strip_suffix(&format!(" (os error {number})")).unwrap_or(&shown).to_string(),
        None => shown,
    }
}

#[cfg(unix)]
fn named_by_number(error: &io::Error) -> Option<&'static str> {
    let number = error.raw_os_error()?;
    let names: [(&[i32], &str); 14] = [
        (&[libc::EAGAIN, libc::EALREADY, libc::EINPROGRESS, libc::EWOULDBLOCK], "BlockingIOError"),
        (&[libc::EPIPE, libc::ESHUTDOWN], "BrokenPipeError"),
        (&[libc::ECHILD], "ChildProcessError"),
        (&[libc::ECONNABORTED], "ConnectionAbortedError"),
        (&[libc::ECONNREFUSED], "ConnectionRefusedError"),
        (&[libc::ECONNRESET], "ConnectionResetError"),
        (&[libc::EEXIST], "FileExistsError"),
        (&[libc::ENOENT], "FileNotFoundError"),
        (&[libc::EISDIR], "IsADirectoryError"),
        (&[libc::ENOTDIR], "NotADirectoryError"),
        (&[libc::EINTR], "InterruptedError"),
        (&[libc::EACCES, libc::EPERM], "PermissionError"),
        (&[libc::ESRCH], "ProcessLookupError"),
        (&[libc::ETIMEDOUT], "TimeoutError"),
    ];
    Some(names.iter().find(|(numbers, _)| numbers.contains(&number)).map_or("OSError", |(_, name)| name))
}

#[cfg(not(unix))]
fn named_by_number(_error: &io::Error) -> Option<&'static str> {
    None
}

fn named_by_kind(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::WouldBlock => "BlockingIOError",
        ErrorKind::BrokenPipe => "BrokenPipeError",
        ErrorKind::ConnectionAborted => "ConnectionAbortedError",
        ErrorKind::ConnectionRefused => "ConnectionRefusedError",
        ErrorKind::ConnectionReset => "ConnectionResetError",
        ErrorKind::AlreadyExists => "FileExistsError",
        ErrorKind::NotFound => "FileNotFoundError",
        ErrorKind::IsADirectory => "IsADirectoryError",
        ErrorKind::NotADirectory => "NotADirectoryError",
        ErrorKind::Interrupted => "InterruptedError",
        ErrorKind::PermissionDenied => "PermissionError",
        ErrorKind::TimedOut => "TimeoutError",
        _ => "OSError",
    }
}
