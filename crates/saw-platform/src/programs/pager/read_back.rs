//! Hands text to a pager through a pipe whose read end saw keeps open until the pager has ended, to
//! count what the pager left unread.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, PipeReader, PipeWriter, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::process::{Child, Command, Stdio};

use crate::programs::one_at_a_time::starting;

const SHELL: &str = "/bin/sh";
const WAIT_FOR_ROOM_MILLISECONDS: libc::c_int = 50;

/// Run the pager command through the shell, its input a pipe saw reads back, and tell whether it took the text.
pub(super) fn shown(command: &str, text: &[u8], environment: &BTreeMap<OsString, OsString>) -> io::Result<bool> {
    let starting = starting();
    let (read_end, write_end) = io::pipe()?;
    let kept = read_end.try_clone()?;
    let mut pager = Command::new(SHELL).arg("-c").arg(OsStr::new(command)).env_clear().envs(crate::own_search_path::with_program_path(environment, &[])).stdin(Stdio::from(read_end)).spawn()?;
    drop(starting);
    let went_in = written_while_the_pager_runs(&mut pager, write_end, text)?;
    let status = pager.wait()?;
    let left_unread = bytes_left_unread(&kept)?;
    Ok(super::pager_took_it(status.code(), went_in, left_unread))
}

/// Write the text into the pager's pipe until all of it is in or the pager has ended, counting what went in.
fn written_while_the_pager_runs(pager: &mut Child, write_end: PipeWriter, text: &[u8]) -> io::Result<usize> {
    set_nonblocking(write_end.as_raw_fd())?;
    let mut remaining = text;
    while !remaining.is_empty() {
        match (&write_end).write(remaining) {
            Ok(0) => break,
            Ok(count) => remaining = &remaining[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if !matches!(pager.try_wait(), Ok(None)) {
                    break;
                }
                wait_for_room(write_end.as_raw_fd());
            }
            Err(_) => break,
        }
    }
    Ok(text.len() - remaining.len())
}

#[allow(unsafe_code)]
fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: F_GETFL reads the flags of a descriptor this process holds open.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: F_SETFL changes the flags of the same open descriptor.
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(unsafe_code)]
fn wait_for_room(fd: RawFd) {
    let mut room = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
    // SAFETY: `room` is one pollfd that outlives the call.
    unsafe { libc::poll(&mut room, 1, WAIT_FOR_ROOM_MILLISECONDS) };
}

/// Count the bytes still waiting in the pipe saw kept open.
#[allow(unsafe_code)]
fn bytes_left_unread(read_end: &PipeReader) -> io::Result<usize> {
    let mut waiting: libc::c_int = 0;
    // SAFETY: FIONREAD writes one int into `waiting`, which outlives the call.
    if unsafe { libc::ioctl(read_end.as_raw_fd(), libc::FIONREAD, &mut waiting) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(waiting).unwrap_or(0))
}
