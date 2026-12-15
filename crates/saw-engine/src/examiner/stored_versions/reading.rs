//! Reads a stored version as main reads one: its bytes up to a cap, its text with NUL bytes
//! dropped, and a version too large to read whole as its head and tail or in windows.

use std::fs::{self, File};
use std::io::{self, Read};

use saw_detect::extensions::extension_of;
use saw_git::history::GitRepo;
use saw_git::history::reads::ObjectReads;
use saw_git::streaming::stream_blob;
use saw_platform::files::{Follow, open_regular};
use saw_platform::programs::streaming::Streaming;

use super::StoredVersions;
use crate::examiner::content::{TRUNCATION_MARKER, content_was_read, texts_in_windows, without_nul};

const CHUNK_BYTES: usize = 1 << 20;

/// Where a stored version's bytes are read from.
enum Opened {
    /// The blob the repository stores.
    Blob(Streaming),
    /// The Git LFS object read in the blob's place.
    Object(File),
}

impl Opened {
    /// Read to the end and tell whether git exited with 0. Returns true for an object on disk.
    fn ended_well(self) -> bool {
        match self {
            Opened::Blob(stream) => stream.finished(),
            Opened::Object(_) => true,
        }
    }
}

impl Read for Opened {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        match self {
            Opened::Blob(stream) => stream.read(into),
            Opened::Object(file) => file.read(into),
        }
    }
}

/// A reader that counts the bytes read through it.
struct Counted<R> {
    inner: R,
    read: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(into)?;
        self.read += count as u64;
        Ok(count)
    }
}

impl StoredVersions<'_> {
    /// Read a path's bytes. Takes the path and the most to read, None for the size limit. Returns
    /// them, or None for a version over the size limit read without a cap, or one not read.
    pub(super) fn bytes_of(&self, path: &str, limit: Option<usize>) -> Option<Vec<u8>> {
        let limit = limit.filter(|limit| *limit > 0);
        let (data, more) = self.stream(path, limit.unwrap_or(self.cap()))?;
        (limit.is_some() || !more).then_some(data)
    }

    /// Read a path's text, NUL bytes dropped. Takes the path. Returns the text, the head and the
    /// tail of a version over the size limit, or None.
    pub(super) fn text_of(&self, path: &str) -> Option<String> {
        let data = match self.bytes_of(path, None) {
            Some(data) => data,
            None => self.head_and_tail(path)?,
        };
        Some(String::from_utf8_lossy(&without_nul(&data)).into_owned())
    }

    /// Read a path for the confirmed content checks. Takes the path. Returns `(lines before, text)`
    /// per window: one for a version within the size limit, else overlapping windows over every byte.
    pub(super) fn windows_of(&self, path: &str) -> Vec<(u64, String)> {
        let Some((data, more)) = self.stream(path, self.cap()) else { return Vec::new() };
        if !more {
            return if data.is_empty() { Vec::new() } else { vec![(0, String::from_utf8_lossy(&without_nul(&data)).into_owned())] };
        }
        let id = self.id_of[path].clone();
        let Some(size) = self.size_of(&id) else {
            self.record_unread_version(path);
            return self.text_of(path).filter(|text| !text.is_empty()).map(|text| vec![(0, text)]).unwrap_or_default();
        };
        let Some(opened) = self.open(&id) else {
            self.record_unread_version(path);
            return Vec::new();
        };
        let mut counted = Counted { inner: opened, read: 0 };
        let is_text = content_was_read(&extension_of(path), &data);
        let (found, stopped) = texts_in_windows(&mut counted, size, self.options.max_file_bytes, is_text);
        if stopped.is_some() || counted.read < size {
            self.record_unread_version(path);
        }
        found
    }

    /// Read at most some bytes of one stored version, or of the object read in its place.
    /// Takes the path, the version's id and the cap. Returns the bytes and whether there were more.
    pub(super) fn stream_blob(&self, path: &str, id: &str, cap: usize) -> Option<(Vec<u8>, bool)> {
        let Some(mut opened) = self.open(id) else {
            self.record_unread_version(path);
            return None;
        };
        let mut data = Vec::new();
        let mut next = [0u8; 1];
        let more = match (&mut opened).take(cap as u64).read_to_end(&mut data).and_then(|_| opened.read(&mut next)) {
            Ok(count) => count > 0,
            Err(_) => {
                self.record_unread_version(path);
                return None;
            }
        };
        if !more && !opened.ended_well() {
            self.record_unread_version(path);
            return None;
        }
        Some((data, more))
    }

    /// Read the two ends of a version too large to read whole, draining every byte between them.
    /// Takes the path. Returns the head, the marker and the tail, the head alone for a short one.
    fn head_and_tail(&self, path: &str) -> Option<Vec<u8>> {
        let half = usize::try_from(self.options.max_file_bytes / 2).unwrap_or(0).max(1);
        let id = self.id_of.get(path)?;
        let Some(mut opened) = self.open(id) else {
            self.record_unread_version(path);
            return None;
        };
        let (mut head, mut tail, mut total) = (Vec::new(), Vec::new(), 0usize);
        let mut chunk = vec![0; CHUNK_BYTES];
        loop {
            let count = match opened.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.record_unread_version(path);
                    return None;
                }
            };
            total += count;
            let wanted = half.saturating_sub(head.len()).min(count);
            head.extend_from_slice(&chunk[..wanted]);
            tail.extend_from_slice(&chunk[..count]);
            tail.drain(..tail.len().saturating_sub(half));
        }
        Some(if total <= half { head } else { [head.as_slice(), TRUNCATION_MARKER, tail.as_slice()].concat() })
    }

    /// Ask the size of a version, or of the object read in its place. Takes the version's id.
    /// Returns the size in bytes, or None.
    fn size_of(&self, id: &str) -> Option<u64> {
        if let Some(object) = self.lfs.objects.borrow().get(id) {
            return fs::metadata(object).ok().map(|found| found.len());
        }
        if let Some(size) = self.shared.sizes.borrow().get(id) {
            return Some(*size);
        }
        let size = *GitRepo::new(&self.root, self.access.git, self.access.pass).blob_sizes(&[id.to_string()])?.get(id)?;
        self.shared.sizes.borrow_mut().insert(id.to_string(), size);
        Some(size)
    }

    /// Start reading a version: the object read in its place, else the blob git stores. Takes the
    /// version's id. Returns the reading, or None when it could not start.
    fn open(&self, id: &str) -> Option<Opened> {
        if let Some(object) = self.lfs.objects.borrow().get(id) {
            return open_regular(object, Follow::NoLinks, None).ok().map(|(file, _)| Opened::Object(file));
        }
        stream_blob(self.access.git, self.access.pass, &self.root, id).ok().map(Opened::Blob)
    }

    fn cap(&self) -> usize {
        usize::try_from(self.options.max_file_bytes).unwrap_or(0)
    }
}
