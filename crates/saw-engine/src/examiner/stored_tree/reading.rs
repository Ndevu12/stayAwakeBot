//! Reads the files HEAD holds as main reads a repository with no working tree: their bytes, their
//! text, and a file too large to read whole as its head and tail or in windows.

use std::io::{self, Read};

use saw_detect::extensions::{extension_of, is_source_ext};
use saw_platform::programs::git::{Context, Request};
use saw_platform::programs::streaming::Streaming;

use super::StoredTree;
use crate::examiner::content::{BINARY_SNIFF_BYTES, TRUNCATION_MARKER, content_was_read, text_of, texts_in_windows, without_nul};
use crate::examiner::folder::Gaps;

impl StoredTree<'_> {
    /// Read a file's bytes. Takes its name, the most bytes to read, when limited, and where to
    /// record what could not be read. Returns them, or None for a file HEAD does not hold, one over
    /// the size limit when the read is not limited, or one that could not be read.
    pub fn read_bytes(&self, name: &str, limit: Option<usize>, gaps: &Gaps) -> Option<Vec<u8>> {
        self.bytes(name, limit, false, gaps)
    }

    /// Read a file's text. Takes its name and where to record what could not be read. Returns the
    /// text, the head and the tail of a source file over the size limit, or None for a binary, a
    /// file over the size limit that is not source, or one that could not be read.
    pub fn read_text(&self, name: &str, gaps: &Gaps) -> Option<String> {
        let extension = extension_of(name);
        let size = self.size_of(name, gaps)?;
        if self.over_the_limit(size) && !is_source_ext(&extension) {
            return None;
        }
        text_of(&self.bytes(name, None, true, gaps)?, &extension)
    }

    /// Read a file for the confirmed content checks. Takes its name and where to record what could
    /// not be read. Returns `(lines before, text)` per window: one window when the file fits the
    /// size limit, else overlapping windows over every byte, keeping only the runs of text of a
    /// binary.
    pub fn source_windows(&self, name: &str, gaps: &Gaps) -> Vec<(u64, String)> {
        let extension = extension_of(name);
        let Some(size) = self.size_of(name, gaps) else { return Vec::new() };
        if !self.over_the_limit(size) {
            let text = if is_source_ext(&extension) { self.read_text(name, gaps) } else { self.text_beyond_source(name, gaps) };
            return text.map(|text| vec![(0, text)]).unwrap_or_default();
        }
        let Some(mut stream) = self.open(name, gaps) else { return Vec::new() };
        let mut first_bytes = Vec::new();
        if (&mut stream).take(BINARY_SNIFF_BYTES as u64).read_to_end(&mut first_bytes).is_err() {
            gaps.record_unread(unread(name));
            return Vec::new();
        }
        let is_text = content_was_read(&extension, &first_bytes);
        let mut whole = io::Cursor::new(first_bytes).chain(stream);
        let (found, stopped) = texts_in_windows(&mut whole, size, self.max_file_bytes, is_text);
        if stopped.is_some() || !whole.into_inner().1.finished() {
            gaps.record_unread(unread(name));
        }
        found
    }

    fn text_beyond_source(&self, name: &str, gaps: &Gaps) -> Option<String> {
        let raw = self.read_bytes(name, None, gaps).filter(|raw| !raw.is_empty())?;
        Some(String::from_utf8_lossy(&without_nul(&raw)).into_owned())
    }

    /// Read the bytes HEAD holds at a name. Takes the name, the most bytes to read, when limited,
    /// whether a file over the size limit is still read, and where to record what could not be
    /// read. Returns the first bytes of a file larger than the limit, the head and the tail of a
    /// file over the size limit read whole, else every byte, or None.
    fn bytes(&self, name: &str, limit: Option<usize>, whole: bool, gaps: &Gaps) -> Option<Vec<u8>> {
        let size = self.size_of(name, gaps)?;
        if !whole && limit.is_none() && self.over_the_limit(size) {
            return None;
        }
        let mut stream = self.open(name, gaps)?;
        let mut data = Vec::new();
        let read = match limit {
            Some(limit) if size > limit as u64 => return self.prefix(name, stream, limit, gaps),
            _ if whole && self.over_the_limit(size) => return self.ends(name, stream, self.max_file_bytes.div_euclid(2).max(1) as u64, gaps),
            _ => stream.read_to_end(&mut data).is_ok() && stream.finished(),
        };
        if !read {
            gaps.record_unread(unread(name));
            return None;
        }
        Some(data)
    }

    fn prefix(&self, name: &str, stream: Streaming, limit: usize, gaps: &Gaps) -> Option<Vec<u8>> {
        let mut data = Vec::new();
        if stream.take(limit as u64).read_to_end(&mut data).is_err() {
            gaps.record_unread(unread(name));
            return None;
        }
        Some(data)
    }

    /// Read the head and the tail of a stored file. Takes its name, its output, the size of each
    /// end and where to record what could not be read. Returns them joined by the truncation
    /// marker, or None.
    fn ends(&self, name: &str, mut stream: Streaming, half: u64, gaps: &Gaps) -> Option<Vec<u8>> {
        let mut head = Vec::new();
        let mut tail: Vec<u8> = Vec::new();
        let mut chunk = vec![0; 1 << 20];
        let mut read = (&mut stream).take(half).read_to_end(&mut head).map(|_| ());
        while read.is_ok() {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => {
                    tail.extend_from_slice(&chunk[..count]);
                    let excess = tail.len().saturating_sub(half as usize);
                    tail.drain(..excess);
                }
                Err(error) => read = Err(error),
            }
        }
        if read.is_err() || !stream.finished() {
            gaps.record_unread(unread(name));
            return None;
        }
        Some([head.as_slice(), TRUNCATION_MARKER, tail.as_slice()].concat())
    }

    /// Return the size of the file HEAD holds at a name, recording a size that could not be read.
    /// Takes the name and where to record it. Returns the size, or None.
    fn size_of(&self, name: &str, gaps: &Gaps) -> Option<u64> {
        let held = self.held(gaps);
        let stored = held.by_name.get(name)?;
        let size = match stored.as_slice() {
            [stored] => held.sizes.get(&stored.oid).copied(),
            _ => None,
        };
        if size.is_none() {
            gaps.record_unread(unread(name));
        }
        size
    }

    /// Start reading the blob HEAD holds at a name. Takes the name and where to record what could
    /// not be read. Returns its output, or None.
    fn open(&self, name: &str, gaps: &Gaps) -> Option<Streaming> {
        let oid = match self.held(gaps).by_name.get(name).map(Vec::as_slice) {
            Some([stored]) => stored.oid.clone(),
            _ => return None,
        };
        let request = Request::new(Context::Untrusted, Some(&self.root), &["cat-file", "blob", &oid]);
        let started = self.git.stream(self.pass, &request).ok();
        if started.is_none() {
            gaps.record_unread(unread(name));
        }
        started
    }

    fn over_the_limit(&self, size: u64) -> bool {
        i64::try_from(size).map_or(true, |size| size > self.max_file_bytes)
    }
}

fn unread(name: &str) -> String {
    format!("{name}: the file could not be read")
}
