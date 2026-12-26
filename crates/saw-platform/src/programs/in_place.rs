//! Runs a program in place of this process: the program replaces it, or runs with its console, input
//! and output while this process waits and ends with its exit code.

use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::Command;

/// Run a program in place of this process with its arguments and the variables to set. Gives
/// back only why it could not start.
pub fn run_in_place_of_this_process(program: &Path, args: &[OsString], set: &[(String, OsString)]) -> io::Error {
    let mut command = Command::new(program);
    command.args(args).envs(set.iter().map(|(name, value)| (name, value)));
    replaced_by(&mut command)
}

#[cfg(unix)]
fn replaced_by(command: &mut Command) -> io::Error {
    use std::os::unix::process::CommandExt;
    let _starting = super::one_at_a_time::starting();
    command.exec()
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn replaced_by(command: &mut Command) -> io::Error {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    // SAFETY: the handler only returns, and stays registered for the life of the process.
    unsafe { SetConsoleCtrlHandler(Some(leave_console_events_to_the_program), 1) };
    match command.status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => error,
    }
}

/// Leave a console event, Ctrl+C among them, to the program this process waits for.
#[cfg(windows)]
#[allow(unsafe_code)]
unsafe extern "system" fn leave_console_events_to_the_program(_event: u32) -> windows_sys::core::BOOL {
    1
}
