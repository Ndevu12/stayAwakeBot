//! Records what reading a folder could not cover.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

use saw_detect::matchers::FilePath;
use saw_platform::files::error_kind_name;

/// How much a record of gaps held at one moment.
#[derive(Debug, Clone, Copy)]
pub struct GapsMark {
    read_errors: usize,
    coverage_notes: usize,
}

/// What reading a folder could not cover, shared by the folder and every other reading of it.
#[derive(Debug, Default)]
pub struct Gaps {
    read_errors: RefCell<Vec<String>>,
    coverage_notes: RefCell<Vec<String>>,
    left_out: RefCell<BTreeSet<String>>,
}

impl Gaps {
    /// Return each file or folder that could not be read, and why. Returns them in the order met.
    pub fn read_errors(&self) -> Vec<String> {
        self.read_errors.borrow().clone()
    }

    /// Return what the reading did not cover beyond its read errors. Returns the notes in the order
    /// met.
    pub fn coverage_notes(&self) -> Vec<String> {
        self.coverage_notes.borrow().clone()
    }

    /// Return the names of the folders the walk left out by the folder names alone, sorted.
    pub fn left_out(&self) -> BTreeSet<String> {
        self.left_out.borrow().clone()
    }

    /// Mark how much the record holds. Returns the mark.
    pub fn mark(&self) -> GapsMark {
        GapsMark { read_errors: self.read_errors.borrow().len(), coverage_notes: self.coverage_notes.borrow().len() }
    }

    /// Drop the read errors and coverage notes recorded after a mark. Takes the mark.
    pub fn rewind(&self, mark: GapsMark) {
        self.read_errors.borrow_mut().truncate(mark.read_errors);
        self.coverage_notes.borrow_mut().truncate(mark.coverage_notes);
    }

    /// Record a read error. Takes it.
    pub fn record_unread(&self, why: String) {
        self.read_errors.borrow_mut().push(why);
    }

    /// Record a file that is present but could not be read, unless a link is at its name. Takes the
    /// name to record, the path and the error.
    pub(super) fn note_unreadable(&self, name: &FilePath, path: &Path, error: &io::Error) {
        if fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink()) {
            return;
        }
        self.record_unread(format!("{}: {}", name.shown(), error_kind_name(error)));
    }

    /// Record a folder the walk could not list. Takes its path relative to the root and the error.
    pub(super) fn note_unwalkable(&self, relative: &str, error: &io::Error) {
        let shown = if relative.is_empty() { "." } else { relative };
        self.record_unread(format!("{shown}/: {}", error_kind_name(error)));
    }

    /// Record a coverage note. Takes the note.
    pub fn record_coverage_note(&self, note: String) {
        self.coverage_notes.borrow_mut().push(note);
    }

    /// Record a coverage note the first time it is met. Takes the note.
    pub fn record_coverage_note_once(&self, note: String) {
        let mut notes = self.coverage_notes.borrow_mut();
        if !notes.contains(&note) {
            notes.push(note);
        }
    }

    /// Record the names of folders the walk left out by the folder names alone.
    pub(super) fn leave_out(&self, names: impl IntoIterator<Item = String>) {
        self.left_out.borrow_mut().extend(names);
    }
}
