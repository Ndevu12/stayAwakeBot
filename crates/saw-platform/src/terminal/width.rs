//! Reads the width of the terminal saw prints to.

use saw_utils::numbers::int_from_text;

use crate::env::Environment;
use crate::search_paths::variable;

const COLUMNS: &str = "COLUMNS";
const FALLBACK_COLUMNS: usize = 80;

/// Return how many columns saw's output may use, read as Python's `shutil.get_terminal_size`
/// reads them. Takes saw's environment. Returns the count.
pub fn columns(env: &Environment) -> usize {
    let given = variable(env.variables(), COLUMNS)
        .and_then(|value| int_from_text(&value, 10).ok())
        .map_or(0, |number| number.to_i64().unwrap_or(if number.is_negative() { i64::MIN } else { i64::MAX }));
    if given > 0 {
        return usize::try_from(given).unwrap_or(usize::MAX);
    }
    match standard_output_columns() {
        0 => FALLBACK_COLUMNS,
        found => found,
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn standard_output_columns() -> usize {
    // SAFETY: `size` is a plain struct the call fills, and it outlives the call.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: TIOCGWINSZ writes one `winsize` into `size` and reads nothing else.
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0 { usize::from(size.ws_col) } else { 0 }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn standard_output_columns() -> usize {
    use windows_sys::Win32::System::Console::{GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_OUTPUT_HANDLE};
    // SAFETY: `info` is a plain struct the call fills, and it outlives the call.
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: both calls take a handle the system owns and write only into `info`.
    let read = unsafe { GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) } != 0;
    if read { usize::try_from(i32::from(info.srWindow.Right) - i32::from(info.srWindow.Left) + 1).unwrap_or(0) } else { 0 }
}
