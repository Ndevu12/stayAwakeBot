//! Keeps an interrupt typed in the pager from stopping saw while the pager runs.

/// The interrupt left ignored until this is dropped.
pub(super) struct Ignored {
    #[cfg(unix)]
    previous: libc::sighandler_t,
}

#[cfg(unix)]
#[allow(unsafe_code)]
impl Ignored {
    /// Ignore the interrupt, keeping the handling it had.
    pub(super) fn start() -> Ignored {
        // SAFETY: SIG_IGN is a disposition the system defines, and the call reads nothing else.
        Ignored { previous: unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) } }
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
impl Drop for Ignored {
    fn drop(&mut self) {
        if self.previous != libc::SIG_ERR {
            // SAFETY: `previous` is the disposition the system gave back for this signal.
            unsafe { libc::signal(libc::SIGINT, self.previous) };
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
unsafe extern "system" fn ignore_ctrl_c(kind: u32) -> i32 {
    i32::from(kind == windows_sys::Win32::System::Console::CTRL_C_EVENT)
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl Ignored {
    /// Ignore Ctrl+C in this process alone.
    pub(super) fn start() -> Ignored {
        // SAFETY: the handler is a plain function with a static lifetime.
        unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(ignore_ctrl_c), 1) };
        Ignored {}
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl Drop for Ignored {
    fn drop(&mut self) {
        // SAFETY: removes the handler `start` added.
        unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(ignore_ctrl_c), 0) };
    }
}
