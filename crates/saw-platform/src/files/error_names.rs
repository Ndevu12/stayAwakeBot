//! Names the kind of an operating-system error, as main names the exception it raises for it.

use std::io::{self, ErrorKind};

/// Name the kind of an operating-system error, as main names the exception it raises for it. Takes
/// the error. Returns the name.
pub fn error_kind_name(error: &io::Error) -> &'static str {
    named_by_number(error).unwrap_or_else(|| named_by_kind(error.kind()))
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
