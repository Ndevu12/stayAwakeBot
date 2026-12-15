//! Tells whether one of saw's standard streams is a terminal.

/// One of the two streams saw writes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardStream {
    Output,
    Error,
}

impl StandardStream {
    /// Tell whether the stream is a terminal, as Python's `isatty` answers for it. Returns the answer.
    #[cfg(unix)]
    pub fn is_terminal(self) -> bool {
        use std::io::IsTerminal;
        match self {
            StandardStream::Output => std::io::stdout().is_terminal(),
            StandardStream::Error => std::io::stderr().is_terminal(),
        }
    }

    /// Tell whether the stream is a terminal, as Python's `isatty` answers for it: a character
    /// device. Returns the answer.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    pub fn is_terminal(self) -> bool {
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, GetFileType};
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
        let which = match self {
            StandardStream::Output => STD_OUTPUT_HANDLE,
            StandardStream::Error => STD_ERROR_HANDLE,
        };
        // SAFETY: both calls take a handle the system owns and read nothing else.
        unsafe { GetFileType(GetStdHandle(which)) == FILE_TYPE_CHAR }
    }
}
