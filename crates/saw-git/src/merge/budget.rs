//! How much the known-payload check reads, and the reading of earlier versions within it.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use crate::history::reads::ObjectReads;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::program_text::decoded_text;

use crate::merge::Unread;
use saw_utils::characters::first_characters;

/// The limits on what the git-history matcher checks and reads, main's values by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// The most merges checked in one scan.
    pub most_merges_checked: usize,
    /// The largest blob read.
    pub largest_blob_bytes: u64,
    /// The most bytes read of one merge's own versions.
    pub merge_bytes: u64,
    /// The most bytes read of earlier versions in one scan.
    pub scan_bytes: u64,
    /// The most earlier versions read in one scan.
    pub scan_files: u64,
    /// The most files read of one parent or one commit at once.
    pub parent_files: usize,
    /// The most texts looked for in what one merge's parents wrote.
    pub parent_searches: usize,
    /// The most bytes read of the files commits wrote, in one scan.
    pub written_bytes: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            most_merges_checked: 2000,
            largest_blob_bytes: 16_000_000,
            merge_bytes: 256_000_000,
            scan_bytes: 64_000_000,
            scan_files: 20_000,
            parent_files: 2_000,
            parent_searches: 64,
            written_bytes: 512_000_000,
        }
    }
}

/// How much the known-payload check may still read of earlier versions in one scan; once either
/// runs out, every later read is refused.
#[derive(Debug)]
pub struct ReadBudget {
    size: Cell<u64>,
    files: Cell<u64>,
}

impl ReadBudget {
    /// Make the budget. Takes the limits. Returns it, full.
    pub fn new(limits: &Limits) -> ReadBudget {
        ReadBudget { size: Cell::new(limits.scan_bytes), files: Cell::new(limits.scan_files) }
    }

    /// Return the bytes still to read.
    pub fn size(&self) -> u64 {
        self.size.get()
    }

    /// Take files and bytes from the budget. Takes the count, the bytes and what they were.
    /// Returns nothing, or that subject unread, the budget then spent, when they are more than it
    /// holds.
    pub fn take(&self, files: u64, size: u64, subject: &str) -> Result<(), Unread> {
        if files > self.files.get() || size > self.size.get() {
            self.size.set(0);
            self.files.set(0);
            return Err(Unread(subject.to_string()));
        }
        self.files.set(self.files.get() - files);
        self.size.set(self.size.get() - size);
        Ok(())
    }
}

/// Read the files a commit or tree stores at some paths, in one batch, within the budget. Takes the
/// reads, the commit or tree, the paths (None for every file), the limits and the budget. Returns
/// each file's text by path in the order listed; a submodule or a folder has none. Returns what
/// could not be read when git could not read one or they are more than the budget covers.
pub fn read_versions(reads: &dyn ObjectReads, treeish: &str, paths: Option<&[SurrogateText]>, limits: &Limits, budget: &ReadBudget) -> Result<Vec<(SurrogateText, String)>, Unread> {
    let subject = format!("the files of {}", first_characters(treeish, 12));
    let Some(held) = reads.entries_at(treeish, paths) else { return Err(Unread(subject)) };
    let blobs: Vec<(SurrogateText, String)> = held.into_iter().filter(|(_, entry)| entry.is_blob()).map(|(path, entry)| (path, entry.oid)).collect();
    if blobs.len() > limits.parent_files {
        return Err(Unread(subject));
    }
    let oids: Vec<String> = blobs.iter().map(|(_, oid)| oid.clone()).collect();
    let Some(sizes) = reads.blob_sizes(&oids) else { return Err(Unread(subject)) };
    let wanted: BTreeSet<&String> = oids.iter().collect();
    let size_of = |oid: &String| sizes.get(oid).copied().unwrap_or(0);
    if wanted.iter().any(|oid| size_of(oid) > limits.largest_blob_bytes) || wanted.iter().map(|oid| size_of(oid)).sum::<u64>() > budget.size() {
        return Err(Unread(subject));
    }
    let wanted: Vec<String> = wanted.into_iter().cloned().collect();
    let read = reads.read_blobs(&wanted, limits.largest_blob_bytes, budget.size());
    budget.take(read.len() as u64, read.values().map(|body| body.len() as u64).sum(), &subject)?;
    let mut texts = Vec::new();
    for (path, oid) in blobs {
        let Some(body) = read.get(&oid) else { return Err(Unread(path.with_surrogates_replaced())) };
        texts.push((path, decoded_text(body)));
    }
    Ok(texts)
}

/// Each file's text by path, or what could not be read.
type FileTexts = Result<Vec<(SurrogateText, String)>, Unread>;

/// Reads, once and in one batch, the versions a commit or tree stores of several paths; every
/// later call fails the way the first read failed.
pub struct Versions<'a> {
    reads: &'a dyn ObjectReads,
    treeish: String,
    paths: Vec<SurrogateText>,
    limits: &'a Limits,
    budget: &'a ReadBudget,
    texts: RefCell<Option<FileTexts>>,
}

impl<'a> Versions<'a> {
    /// Make the reading. Takes the reads, the commit or tree, the paths, the limits and the budget.
    /// Returns it, nothing read yet.
    pub fn new(reads: &'a dyn ObjectReads, treeish: &str, paths: Vec<SurrogateText>, limits: &'a Limits, budget: &'a ReadBudget) -> Versions<'a> {
        Versions { reads, treeish: treeish.to_string(), paths, limits, budget, texts: RefCell::new(None) }
    }

    /// Read one path's version. Takes the path. Returns its text in a list, empty where none is
    /// stored, or why the batch could not be read.
    pub fn of(&self, path: &SurrogateText) -> Result<Vec<String>, Unread> {
        let mut texts = self.texts.borrow_mut();
        let texts = texts.get_or_insert_with(|| read_versions(self.reads, &self.treeish, Some(&self.paths), self.limits, self.budget));
        match texts {
            Ok(texts) => Ok(texts.iter().filter(|(held, _)| held == path).map(|(_, text)| text.clone()).collect()),
            Err(unread) => Err(unread.clone()),
        }
    }
}
