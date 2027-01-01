//! Writes a finished report with a typewriter cadence, or at once when live output is off.

use std::io::{self, Write};
use std::thread::sleep;
use std::time::Duration;

use saw_utils::characters::is_space;

const CHARACTERS_PER_SECOND: f64 = 260.0;
const LONGEST_WRITE_SECONDS: f64 = 1.2;

/// Writes text a word at a time when live output is on, at once when it is off. A command may write to it as to its stream.
pub struct Typewriter<'o, W: Write + ?Sized> {
    out: &'o mut W,
    live: bool,
}

/// Split text into words, each with the white space that follows it, and runs of white space that
/// lead it. Takes the text. Returns the pieces, which join back into the text.
fn words_with_their_spaces(text: &str) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut after_space = false;
    for (at, ch) in text.char_indices() {
        let space = is_space(ch);
        if !space && after_space && at > start {
            pieces.push(&text[start..at]);
            start = at;
        }
        after_space = space;
    }
    pieces.push(&text[start..]);
    pieces
}

impl<'o, W: Write + ?Sized> Typewriter<'o, W> {
    /// Make a typewriter. Takes the stream it writes to and whether live output is on. Returns it.
    pub fn new(out: &'o mut W, live: bool) -> Typewriter<'o, W> {
        Typewriter { out, live }
    }

    /// Write text, a word at a time when live output is on, the whole of it taking at most 1.2
    /// seconds. Takes the text. Returns the error writing it met.
    pub fn write(&mut self, text: &str) -> io::Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        if !self.live {
            self.out.write_all(text.as_bytes())?;
            return self.out.flush();
        }
        let characters = text.chars().count() as f64;
        let mut delay = 1.0 / CHARACTERS_PER_SECOND;
        let total = characters * delay;
        if total > LONGEST_WRITE_SECONDS {
            delay *= LONGEST_WRITE_SECONDS / total;
        }
        for piece in words_with_their_spaces(text) {
            self.out.write_all(piece.as_bytes())?;
            self.out.flush()?;
            sleep(Duration::from_secs_f64(delay * piece.chars().count() as f64));
        }
        Ok(())
    }

    /// Write text and end the line. Takes the text. Returns the error writing it met.
    pub fn line(&mut self, text: &str) -> io::Result<()> {
        self.write(&format!("{text}\n"))
    }

    /// Write a finished report, ending its line when the text does not. Takes the text. Returns the
    /// error writing it met.
    pub fn report(&mut self, text: &str) -> io::Result<()> {
        if text.ends_with('\n') { self.write(text) } else { self.line(text) }
    }
}

impl<W: Write + ?Sized> Write for Typewriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match std::str::from_utf8(bytes) {
            Ok(text) => Typewriter::write(self, text)?,
            Err(_) => self.out.write_all(bytes)?,
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
