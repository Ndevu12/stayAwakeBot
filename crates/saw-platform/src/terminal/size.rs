//! Reads the size of the terminal saw prints to.

use saw_utils::numbers::int_from_text;

use crate::env::Environment;
use crate::search_paths::variable;

const COLUMNS: &str = "COLUMNS";
const LINES: &str = "LINES";
const FALLBACK_COLUMNS: usize = 80;
const FALLBACK_LINES: usize = 24;

/// Return how many columns saw's output may use, read as Python's `shutil.get_terminal_size`
/// reads them. Takes saw's environment. Returns the count.
pub fn columns(env: &Environment) -> usize {
    measured(env, COLUMNS, || standard_output_size().0, FALLBACK_COLUMNS)
}

/// Return how many lines the terminal shows: LINES when it holds a positive number, else the height
/// of the terminal on standard output, else 24.
pub fn lines(env: &Environment) -> usize {
    measured(env, LINES, || standard_output_size().1, FALLBACK_LINES)
}

fn measured(env: &Environment, name: &str, from_the_terminal: impl Fn() -> usize, fallback: usize) -> usize {
    let given = variable(env.variables(), name)
        .and_then(|value| int_from_text(&value, 10).ok())
        .map_or(0, |number| number.to_i64().unwrap_or(if number.is_negative() { i64::MIN } else { i64::MAX }));
    if given > 0 {
        return usize::try_from(given).unwrap_or(usize::MAX);
    }
    match from_the_terminal() {
        0 => fallback,
        found => found,
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn standard_output_size() -> (usize, usize) {
    // SAFETY: `size` is a plain struct the call fills, and it outlives the call.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: TIOCGWINSZ writes one `winsize` into `size` and reads nothing else.
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0 { (usize::from(size.ws_col), usize::from(size.ws_row)) } else { (0, 0) }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn standard_output_size() -> (usize, usize) {
    use windows_sys::Win32::System::Console::{GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_OUTPUT_HANDLE};
    // SAFETY: `info` is a plain struct the call fills, and it outlives the call.
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: both calls take a handle the system owns and write only into `info`.
    let read = unsafe { GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) } != 0;
    if !read {
        return (0, 0);
    }
    let window = info.srWindow;
    let span = |low: i16, high: i16| usize::try_from(i32::from(high) - i32::from(low) + 1).unwrap_or(0);
    (span(window.Left, window.Right), span(window.Top, window.Bottom))
}
