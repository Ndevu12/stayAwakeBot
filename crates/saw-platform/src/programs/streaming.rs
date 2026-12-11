//! Starts a program whose output saw reads while it runs.

use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::Duration;

use super::{Invocation, RunError, program_to_start};

const CHUNK_BYTES: usize = 1 << 16;
const CHUNKS_AHEAD: usize = 4;

/// A running program whose standard output is read while it runs. A read that waits longer than the
/// program's time limit fails, and dropping it stops the program.
pub struct Streaming {
    child: Child,
    chunks: Receiver<io::Result<Vec<u8>>>,
    held: Vec<u8>,
    taken: usize,
    ended: bool,
    limit: Duration,
}

/// Start one program and read its output while it runs. Takes the invocation. Returns the running
/// program, or why it did not start.
pub fn start(invocation: &Invocation) -> Result<Streaming, RunError> {
    let mut command = Command::new(program_to_start(invocation)?);
    command.args(&invocation.args).args(&invocation.paths).env_clear().envs(&invocation.env);
    if let Some(cwd) = &invocation.cwd {
        command.current_dir(cwd);
    }
    command
        .stdin(if invocation.stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(RunError::NotStarted)?;
    if let Some((bytes, mut pipe)) = invocation.stdin.clone().zip(child.stdin.take()) {
        thread::spawn(move || {
            let _ = pipe.write_all(&bytes);
        });
    }
    let (sender, chunks) = mpsc::sync_channel(CHUNKS_AHEAD);
    if let Some(pipe) = child.stdout.take() {
        thread::spawn(move || forward(pipe, sender));
    }
    Ok(Streaming { child, chunks, held: Vec::new(), taken: 0, ended: false, limit: invocation.timeout })
}

/// Pass a pipe's bytes on in chunks until it ends, fails or nobody reads them. Takes the pipe and
/// where to send them.
fn forward(mut pipe: impl Read, sender: SyncSender<io::Result<Vec<u8>>>) {
    loop {
        let mut chunk = vec![0; CHUNK_BYTES];
        match pipe.read(&mut chunk) {
            Ok(0) => return,
            Ok(read) => {
                chunk.truncate(read);
                if sender.send(Ok(chunk)).is_err() {
                    return;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                let _ = sender.send(Err(error));
                return;
            }
        }
    }
}

impl Streaming {
    /// Read the output to its end and wait for the program. Returns whether every byte was read
    /// and the program exited with 0.
    pub fn finished(mut self) -> bool {
        let drained = io::copy(&mut self, &mut io::sink()).is_ok();
        drained && self.child.wait().is_ok_and(|status| status.success())
    }
}

impl Read for Streaming {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        while self.taken == self.held.len() {
            if self.ended || into.is_empty() {
                return Ok(0);
            }
            match self.chunks.recv_timeout(self.limit) {
                Ok(chunk) => {
                    self.held = chunk?;
                    self.taken = 0;
                }
                Err(RecvTimeoutError::Disconnected) => self.ended = true,
                Err(RecvTimeoutError::Timeout) => {
                    let _ = self.child.kill();
                    self.ended = true;
                    return Err(io::Error::new(io::ErrorKind::TimedOut, format!("sent nothing within {}s", self.limit.as_secs())));
                }
            }
        }
        let count = into.len().min(self.held.len() - self.taken);
        into[..count].copy_from_slice(&self.held[self.taken..self.taken + count]);
        self.taken += count;
        Ok(count)
    }
}

impl Drop for Streaming {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
