//! Walks a byte stream in overlapping windows.

use std::io::{self, Read};
use std::ops::ControlFlow;

/// One overlapping window of a byte stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// How many lines come before the window.
    pub lines_before: usize,
    pub bytes: Vec<u8>,
}

/// Walk a byte stream in overlapping windows, the last one ending at the end of the stream. Takes
/// a reader, the stream's size, the window size and the overlap. Returns the windows read, and the
/// error that stopped the reading when one did.
pub fn windows<R: Read>(reader: &mut R, size: u64, window: usize, overlap: usize) -> (Vec<Window>, Option<io::Error>) {
    let mut out = Vec::new();
    let read = each_window(reader, size, window, overlap, &mut |window| {
        out.push(window);
        ControlFlow::Continue(())
    });
    (out, read.err())
}

/// Give a byte stream's overlapping windows to `visit` one at a time, until it breaks or the stream ends.
pub fn each_window<R: Read>(reader: &mut R, size: u64, window: usize, overlap: usize, visit: &mut dyn FnMut(Window) -> ControlFlow<()>) -> io::Result<()> {
    let window = window.max(1);
    let step = window.saturating_sub(overlap.min(window / 2)).max(1);
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    let (mut buffer, mut position, mut lines_before, mut ended) = (Vec::new(), 0usize, 0usize, false);
    loop {
        while buffer.len() < window && !ended {
            let mut chunk = vec![0u8; window - buffer.len()];
            let read = match reader.read(&mut chunk) {
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            ended = read == 0;
            buffer.extend_from_slice(&chunk[..read]);
        }
        if buffer.is_empty() {
            return Ok(());
        }
        if visit(Window { lines_before, bytes: buffer.clone() }).is_break() || ended || position + buffer.len() >= size {
            return Ok(());
        }
        let advance = step.min(size.saturating_sub(window).saturating_sub(position));
        lines_before += buffer[..advance.min(buffer.len())].iter().filter(|b| **b == b'\n').count();
        buffer.drain(..advance.min(buffer.len()));
        position += advance;
    }
}
