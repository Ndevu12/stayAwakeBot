//! A folder held in memory, for tests that run matchers and readers over it.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use saw_detect::matchers::git_exec_surface::GitExecView;
use saw_detect::matchers::git_history::{HistoryNote, HistoryView};
use saw_detect::matchers::symlink::Links;
use saw_detect::matchers::{FilePath, Target};

thread_local! {
    static UNREAD: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Gives what matchers run on this thread noted they could not read, and forgets it.
#[allow(dead_code)]
pub fn take_unread() -> Vec<String> {
    UNREAD.with(|unread| std::mem::take(&mut *unread.borrow_mut()))
}

/// A folder held in memory: each file's bytes, and the lockfiles its project holds beside them.
pub struct Folder(pub BTreeMap<String, Vec<u8>>, pub Vec<FilePath>);

impl Target for Folder {
    fn files(&self) -> Vec<FilePath> {
        self.0.keys().map(|path| FilePath::of_text(path.as_str())).collect()
    }

    fn read_text(&self, path: &FilePath) -> Option<String> {
        self.0.get(path.shown()).map(|bytes| String::from_utf8_lossy(bytes).into_owned())
    }

    fn source_windows(&self, _path: &FilePath) -> Vec<(u64, String)> {
        Vec::new()
    }

    fn read_bytes(&self, path: &FilePath, limit: Option<usize>) -> Option<Vec<u8>> {
        self.0.get(path.shown()).map(|bytes| bytes[..limit.unwrap_or(bytes.len()).min(bytes.len())].to_vec())
    }

    fn scan_build_outputs(&self) -> bool {
        false
    }

    fn links(&self) -> Links {
        Links::RootUnresolved
    }

    fn git_exec_surface(&self) -> Option<GitExecView<'_>> {
        None
    }

    fn record_unread(&self, why: String) {
        UNREAD.with(|unread| unread.borrow_mut().push(why));
    }

    fn git_history(&self) -> Option<HistoryView<'_>> {
        None
    }

    fn record_history_note(&self, _note: HistoryNote) {}

    fn installed_place(&self) -> Option<&saw_detect::dependencies::installed::ScanPlace> {
        None
    }

    fn deep_scan(&self) -> bool {
        false
    }

    fn dependency_advisories(&self) -> bool {
        false
    }

    fn external_audit(&self) -> bool {
        false
    }

    fn names_one_file(&self) -> bool {
        false
    }

    fn lockfiles_beside(&self) -> Vec<FilePath> {
        self.1.clone()
    }

    fn root_folder(&self) -> Option<&Path> {
        None
    }

    fn record_coverage_note(&self, _note: String) {}
}

/// Hold these files, each under exactly its name.
pub fn folder(files: &[(&str, &str)]) -> Folder {
    Folder(files.iter().map(|(path, text)| (path.to_string(), text.as_bytes().to_vec())).collect(), Vec::new())
}
