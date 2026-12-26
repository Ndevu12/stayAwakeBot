//! Runs a program attached to this process's terminal and waits for it, with no time limit: with
//! every stream shared, or with its output read while its errors reach the terminal.

use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

use super::one_at_a_time::starting;

/// Run a program with this process's input, output and errors, without the variables named, and
/// wait for it. Gives its exit code, none when a signal ended it, or why it did not start.
pub fn waited(program: &Path, args: &[OsString], removed: &[&str]) -> io::Result<Option<i32>> {
    let mut command = Command::new(program);
    command.args(args);
    for name in removed {
        command.env_remove(name);
    }
    waited_for(&mut command)
}

/// Run a program in a folder with this process's input, output and errors, without the variables
/// named and with the ones set, and wait for it. Gives its exit code, or why it did not start.
pub fn waited_in(program: &Path, args: &[OsString], folder: &Path, removed: &[&str], set: &[(String, OsString)]) -> io::Result<Option<i32>> {
    let mut command = Command::new(program);
    command.args(args).current_dir(folder);
    for name in removed {
        command.env_remove(name);
    }
    command.envs(set.iter().map(|(name, value)| (name, value)));
    waited_for(&mut command)
}

fn waited_for(command: &mut Command) -> io::Result<Option<i32>> {
    let starting = starting();
    let child = command.spawn();
    drop(starting);
    child?.wait().map(|status| status.code())
}

/// Run a program with no input, read its output while its errors reach this terminal, and wait
/// for it. Gives its exit code, none when a signal ended it, and its output.
pub fn output_read(program: &Path, args: &[OsString]) -> io::Result<(Option<i32>, Vec<u8>)> {
    let starting = starting();
    let child = Command::new(program).args(args).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn();
    drop(starting);
    let done = child?.wait_with_output()?;
    Ok((done.status.code(), done.stdout))
}

/// End this process with an exit code.
pub fn exit_with(code: i32) -> ! {
    std::process::exit(code)
}
