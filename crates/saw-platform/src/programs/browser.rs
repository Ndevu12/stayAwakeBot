//! Opens an address in the operator's browser: each program the `BROWSER` variable names first,
//! then the system's own opener.

use std::path::PathBuf;
use std::time::Duration;

use super::{run_in_saws_environment, Invocation};
use crate::env::Environment;

const BROWSER_VARIABLE: &str = "BROWSER";
const ADDRESS_MARK: &str = "%s";

/// Open an address in a browser, giving whether a browser took it.
pub fn open_in_browser(url: &str, env: &Environment, time_limit: Duration) -> bool {
    let chosen = env.os_value(BROWSER_VARIABLE).map(|value| value.to_string_lossy().into_owned()).unwrap_or_default();
    let separator = if cfg!(windows) { ';' } else { ':' };
    for choice in chosen.split(separator).filter(|choice| !choice.is_empty()) {
        if opened_by(&command_for(choice, url), time_limit) {
            return true;
        }
    }
    opened_by_the_system(url, time_limit)
}

/// Write the command a `BROWSER` choice names: its words with the address in place of `%s`, else
/// the choice followed by the address.
fn command_for(choice: &str, url: &str) -> Vec<String> {
    if choice.contains(ADDRESS_MARK) {
        return choice.split_whitespace().map(|word| word.replace(ADDRESS_MARK, url)).collect();
    }
    vec![choice.to_string(), url.to_string()]
}

/// Run a browser command and tell whether it exited with 0.
fn opened_by(command: &[String], time_limit: Duration) -> bool {
    let Some((program, args)) = command.split_first() else { return false };
    let invocation = Invocation { program: PathBuf::from(program), args: args.to_vec(), timeout: time_limit, ..Invocation::default() };
    run_in_saws_environment(&invocation).is_ok_and(|finished| finished.succeeded())
}

/// Open an address with the opener macOS ships.
#[cfg(target_os = "macos")]
fn opened_by_the_system(url: &str, time_limit: Duration) -> bool {
    crate::system_programs::system_program(&["/usr/bin/open"])
        .is_some_and(|open| opened_by(&[open.display().to_string(), url.to_string()], time_limit))
}

/// Open an address with the desktop's opener.
#[cfg(all(unix, not(target_os = "macos")))]
fn opened_by_the_system(url: &str, time_limit: Duration) -> bool {
    crate::system_programs::system_program(&["/usr/bin/xdg-open", "/usr/local/bin/xdg-open", "/bin/xdg-open"])
        .is_some_and(|open| opened_by(&[open.display().to_string(), url.to_string()], time_limit))
}

/// Open an address with the shell's default handler for it.
#[cfg(windows)]
#[allow(unsafe_code)]
fn opened_by_the_system(url: &str, _time_limit: Duration) -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide = |text: &str| text.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (verb, target) = (wide("open"), wide(url));
    // SAFETY: both strings end in a null and outlive the call, and no window or folder is named.
    let answer = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), target.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL) };
    answer as isize > 32
}
