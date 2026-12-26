//! Reads standard input for a command that stays running, which goes on with the new program after an upgrade.

use std::io::{self, BufRead, BufReader, Read};

use super::own_program::OwnProgram;

/// Give a command its input until the input closes, starting the new program in between once an upgrade replaced this one.
pub fn answered_until_closed<T>(mut answer: impl FnMut(&mut dyn BufRead) -> T) -> T {
    let mut own = OwnProgram::noted();
    loop {
        let mut input = BufReader::new(UntilReplaced { own: &mut own, waits_for_a_line: true, has_ended_for_the_new_one: false });
        let answered = answer(&mut input);
        if !input.get_ref().has_ended_for_the_new_one {
            return answered;
        }
        own.go_on_with_the_new_one();
    }
}

/// Standard input, which also ends when this program was replaced while every line read was answered.
struct UntilReplaced<'a> {
    own: &'a mut OwnProgram,
    waits_for_a_line: bool,
    has_ended_for_the_new_one: bool,
}

impl Read for UntilReplaced<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        while self.waits_for_a_line && !has_input()? {
            if self.own.was_replaced() {
                self.has_ended_for_the_new_one = true;
                return Ok(0);
            }
        }
        let read = read_unbuffered(into)?;
        self.waits_for_a_line = into[..read].last() == Some(&b'\n');
        Ok(read)
    }
}

/// Wait a moment for standard input to hold something to read, its end included.
#[cfg(unix)]
#[allow(unsafe_code)]
fn has_input() -> io::Result<bool> {
    const MILLISECONDS_BETWEEN_LOOKS: libc::c_int = 2_000;
    let mut watched = libc::pollfd { fd: libc::STDIN_FILENO, events: libc::POLLIN, revents: 0 };
    // SAFETY: the one pollfd is a local that outlives the call.
    match unsafe { libc::poll(&mut watched, 1, MILLISECONDS_BETWEEN_LOOKS) } {
        0 => Ok(false),
        1.. => Ok(true),
        _ => match io::Error::last_os_error() {
            error if error.kind() == io::ErrorKind::Interrupted => Ok(false),
            error => Err(error),
        },
    }
}

/// Read standard input with nothing kept back for a later read, which the new program would miss. One that cannot be read at all has
/// ended, the way the standard library reads it.
#[cfg(unix)]
fn read_unbuffered(into: &mut [u8]) -> io::Result<usize> {
    use std::os::fd::AsFd;
    let read = io::stdin().as_fd().try_clone_to_owned().and_then(|input| std::fs::File::from(input).read(into));
    if read.as_ref().is_err_and(|error| error.raw_os_error() == Some(libc::EBADF)) { Ok(0) } else { read }
}

#[cfg(not(unix))]
fn read_unbuffered(into: &mut [u8]) -> io::Result<usize> {
    io::stdin().read(into)
}
