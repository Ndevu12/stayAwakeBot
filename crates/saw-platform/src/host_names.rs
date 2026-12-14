//! Reads this host's name and the login name of the account saw runs as, as Python's
//! `socket.gethostname` and `getpass.getuser` give them.

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::env::Environment;

const LOGIN_VARIABLES: [&str; 4] = ["LOGNAME", "USER", "LNAME", "USERNAME"];

/// Return the login name as Python's text: the first of `LOGNAME`, `USER`, `LNAME` and `USERNAME`
/// that holds a value, its bytes kept as `os.environ` keeps them, else the name of the account saw
/// runs as. Takes the environment. Returns the name, or none when neither gives one.
pub fn login_name(env: &Environment) -> Option<SurrogateText> {
    if let Some(named) = LOGIN_VARIABLES.iter().find_map(|name| env.text(name).filter(|value| !value.view().is_empty())) {
        return Some(named);
    }
    account_name()
}

#[cfg(unix)]
fn account_name() -> Option<SurrogateText> {
    crate::account::account_by_uid(crate::account::user_id()).map(|account| SurrogateText::from(account.name))
}

#[cfg(not(unix))]
fn account_name() -> Option<SurrogateText> {
    None
}

/// Read this host's name as Python's text. Returns it, if the system gives one.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn host_name() -> Option<SurrogateText> {
    let mut buffer = [0u8; 1024];
    // SAFETY: the buffer is a local of the length passed, and gethostname writes at most that many bytes.
    let status = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len() - 1) };
    if status != 0 {
        return None;
    }
    let end = buffer.iter().position(|&byte| byte == 0).unwrap_or(buffer.len() - 1);
    Some(saw_utils::encodings::surrogate_escape::decoded(&buffer[..end]))
}

/// Read this host's name as Python's text. Returns it, if the system gives one.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn host_name() -> Option<SurrogateText> {
    use windows_sys::Win32::System::SystemInformation::{ComputerNamePhysicalDnsHostname, GetComputerNameExW};
    let mut size: u32 = 0;
    // SAFETY: a null buffer with a size of zero asks only for the size needed.
    unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, std::ptr::null_mut(), &mut size) };
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u16; size as usize];
    // SAFETY: the buffer holds `size` wide characters.
    let filled = unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, buffer.as_mut_ptr(), &mut size) };
    if filled == 0 {
        return None;
    }
    use std::os::windows::ffi::OsStringExt;
    let name = std::ffi::OsString::from_wide(&buffer[..size as usize]);
    Some(crate::files::path_text(std::path::Path::new(&name)))
}
