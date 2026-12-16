//! The matchers' reading of one round of stored versions.

use std::path::Path;

use saw_detect::dependencies::installed::ScanPlace;
use saw_detect::matchers::Target;
use saw_detect::matchers::git_exec_surface::GitExecView;
use saw_detect::matchers::git_history::{HistoryNote, HistoryView};
use saw_detect::matchers::symlink::Links;
use saw_platform::deadline::Deadline;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::StoredVersions;
use crate::examiner::folder::GapsMark;
use crate::examiner::matcher_runs::Examined;

impl Target for StoredVersions<'_> {
    fn files(&self) -> Vec<String> {
        self.versions.iter().map(|(path, _)| path).filter(|path| !self.is_set_aside(path)).cloned().collect()
    }

    fn deadline(&self) -> Deadline {
        self.deadline
    }

    fn read_text(&self, path: &str) -> Option<String> {
        self.deadline.stop_if_passed();
        if self.is_set_aside(path) { None } else { self.text_of(path) }
    }

    fn source_windows(&self, path: &str) -> Vec<(u64, String)> {
        self.deadline.stop_if_passed();
        if self.is_set_aside(path) { Vec::new() } else { self.windows_of(path) }
    }

    fn source_windows_named(&self, path: &SurrogateText) -> Vec<(u64, String)> {
        self.source_windows(&path.with_surrogates_replaced())
    }

    fn read_bytes(&self, path: &str, limit: Option<usize>) -> Option<Vec<u8>> {
        self.deadline.stop_if_passed();
        if self.is_set_aside(path) { None } else { self.bytes_of(path, limit) }
    }

    fn scan_build_outputs(&self) -> bool {
        self.options.scan_build_outputs
    }

    fn links(&self) -> Links {
        Links::Stored(self.links.clone())
    }

    fn git_exec_surface(&self) -> Option<GitExecView<'_>> {
        None
    }

    fn record_unread(&self, why: String) {
        self.shared.gaps.record_unread(why);
    }

    fn git_history(&self) -> Option<HistoryView<'_>> {
        Some(HistoryView {
            history: &self.history,
            merge_scope: self.merge_scope.clone(),
            exclude_dirs: self.options.exclude_dirs.iter().cloned().collect(),
        })
    }

    fn record_history_note(&self, note: HistoryNote) {
        self.notes.keep(note, &self.shared.gaps);
    }

    fn installed_place(&self) -> Option<&ScanPlace> {
        None
    }

    fn deep_scan(&self) -> bool {
        self.options.deep
    }

    fn dependency_advisories(&self) -> bool {
        self.options.dependency_advisories
    }

    fn external_audit(&self) -> bool {
        self.options.external_audit
    }

    fn names_one_file(&self) -> bool {
        false
    }

    fn root_folder(&self) -> Option<&Path> {
        Some(&self.root)
    }

    fn record_coverage_note(&self, note: String) {
        self.shared.gaps.record_coverage_note_once(note);
    }
}

/// How much a round's records held at one moment.
#[derive(Debug, Clone, Copy)]
pub struct VersionsMark {
    gaps: GapsMark,
    merges_left_unchecked: usize,
}

impl Examined for StoredVersions<'_> {
    type Mark = VersionsMark;

    fn unnarrowed(&self) -> Option<Self> {
        None
    }

    fn mark(&self) -> VersionsMark {
        VersionsMark { gaps: self.shared.gaps.mark(), merges_left_unchecked: self.notes.merges_left_unchecked.borrow().len() }
    }

    fn rewind(&self, mark: VersionsMark) {
        self.shared.gaps.rewind(mark.gaps);
        self.notes.merges_left_unchecked.borrow_mut().truncate(mark.merges_left_unchecked);
    }

    fn set_aside(&self, name: String) {
        self.set_aside.borrow_mut().insert(name);
    }

    fn is_set_aside(&self, name: &str) -> bool {
        self.set_aside.borrow().contains(name)
    }
}
