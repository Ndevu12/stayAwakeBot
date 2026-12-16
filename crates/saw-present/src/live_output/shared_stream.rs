//! One stream several writers share while a run works: the lines it prints, its progress events and
//! the board a terminal shows, each write kept whole.

use std::io::{self, Write};
use std::sync::{Mutex, MutexGuard};

/// A stream several writers share, on one thread or several.
pub struct SharedStream<'o> {
    stream: Mutex<&'o mut (dyn Write + Send)>,
}

/// One writer of a shared stream.
pub struct SharedWriter<'s, 'o> {
    shared: &'s SharedStream<'o>,
}

impl<'o> SharedStream<'o> {
    /// Share a stream.
    pub fn new(stream: &'o mut (dyn Write + Send)) -> SharedStream<'o> {
        SharedStream { stream: Mutex::new(stream) }
    }

    /// Give a writer of the stream.
    pub fn writer(&self) -> SharedWriter<'_, 'o> {
        SharedWriter { shared: self }
    }

    fn locked(&self) -> MutexGuard<'_, &'o mut (dyn Write + Send)> {
        self.stream.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Write for SharedWriter<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.shared.locked().write(bytes)
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.shared.locked().write_all(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.shared.locked().flush()
    }
}
