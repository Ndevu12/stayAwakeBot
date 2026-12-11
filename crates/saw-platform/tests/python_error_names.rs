//! Tests that an operating-system error is named as Python names the exception it raises for it.

use std::io::{self, ErrorKind};

use saw_platform::files::python_error_name;

#[test]
fn an_error_without_a_number_is_named_by_its_kind() {
    let named = [
        (ErrorKind::NotFound, "FileNotFoundError"),
        (ErrorKind::PermissionDenied, "PermissionError"),
        (ErrorKind::NotADirectory, "NotADirectoryError"),
        (ErrorKind::IsADirectory, "IsADirectoryError"),
        (ErrorKind::AlreadyExists, "FileExistsError"),
        (ErrorKind::Interrupted, "InterruptedError"),
        (ErrorKind::TimedOut, "TimeoutError"),
        (ErrorKind::WouldBlock, "BlockingIOError"),
        (ErrorKind::InvalidData, "OSError"),
    ];
    for (kind, name) in named {
        assert_eq!(python_error_name(&io::Error::new(kind, "made")), name, "{kind:?}");
    }
}

#[cfg(unix)]
#[test]
fn an_error_number_is_named_as_python_names_it() {
    let named = [
        (libc::ENOENT, "FileNotFoundError"),
        (libc::EACCES, "PermissionError"),
        (libc::EPERM, "PermissionError"),
        (libc::ENOTDIR, "NotADirectoryError"),
        (libc::EISDIR, "IsADirectoryError"),
        (libc::EAGAIN, "BlockingIOError"),
        (libc::EINPROGRESS, "BlockingIOError"),
        (libc::EPIPE, "BrokenPipeError"),
        (libc::ESRCH, "ProcessLookupError"),
        (libc::ELOOP, "OSError"),
        (libc::EIO, "OSError"),
        (libc::ENAMETOOLONG, "OSError"),
    ];
    for (number, name) in named {
        assert_eq!(python_error_name(&io::Error::from_raw_os_error(number)), name, "{number}");
    }
}
