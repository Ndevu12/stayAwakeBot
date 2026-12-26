//! The matchers' reading of a local folder.

use std::path::Path;

use saw_detect::dependencies::installed::ScanPlace;
use saw_detect::matchers::{FilePath, Target};
use saw_detect::matchers::git_exec_surface::GitExecView;
use saw_detect::matchers::git_history::{HistoryNote, HistoryView};
use saw_detect::matchers::symlink::Links;
use saw_git::exec_surface::{ExecSurface, read_exec_surface, read_exec_surface_with};
use saw_platform::deadline::Deadline;

use super::{GitAccess, LocalTarget, TargetMark};
use crate::examiner::matcher_runs::Examined;
use crate::planner::SettingsOf;
use crate::policy::Coverage;

impl<'a> Examined for LocalTarget<'a> {
    type Mark = TargetMark;

    fn unnarrowed(&self) -> Option<LocalTarget<'a>> {
        Some(LocalTarget::unnarrowed(self))
    }

    fn mark(&self) -> TargetMark {
        LocalTarget::mark(self)
    }

    fn rewind(&self, mark: TargetMark) {
        LocalTarget::rewind(self, mark);
    }

    fn set_aside(&self, name: FilePath) {
        LocalTarget::set_aside(self, name);
    }

    fn is_set_aside(&self, name: &FilePath) -> bool {
        LocalTarget::is_set_aside(self, name)
    }
}

impl Target for LocalTarget<'_> {
    fn files(&self) -> Vec<FilePath> {
        let listed = match (&self.stored, self.folder.narrowed_names()) {
            (Some(_), Some(narrowed)) => narrowed,
            (Some(tree), None) => tree.files(self.folder.gaps()),
            (None, Some(narrowed)) if !self.names_one_file => narrowed,
            (None, _) => self.folder.files().into_iter().chain(self.files_beside_the_listing()).collect(),
        };
        listed.into_iter().filter(|name| !self.is_set_aside(name)).collect()
    }

    fn deadline(&self) -> Deadline {
        self.deadline
    }

    fn read_text(&self, path: &FilePath) -> Option<String> {
        self.deadline.stop_if_passed();
        match self.in_git(path) {
            _ if self.is_set_aside(path) => None,
            Some(tree) => tree.read_text(path, self.folder.gaps()),
            None => self.folder.read_text(path),
        }
    }

    fn source_windows(&self, path: &FilePath) -> Vec<(u64, String)> {
        self.deadline.stop_if_passed();
        match self.in_git(path) {
            _ if self.is_set_aside(path) => Vec::new(),
            Some(tree) => tree.source_windows(path, self.folder.gaps()),
            None => self.folder.source_windows(path),
        }
    }

    fn read_bytes(&self, path: &FilePath, limit: Option<usize>) -> Option<Vec<u8>> {
        self.deadline.stop_if_passed();
        match self.in_git(path) {
            _ if self.is_set_aside(path) => None,
            Some(tree) => tree.read_bytes(path, limit, self.folder.gaps()),
            None => self.folder.read_bytes(path, limit),
        }
    }

    fn scan_build_outputs(&self) -> bool {
        self.options.scan_build_outputs
    }

    fn links(&self) -> Links {
        self.links_on_disk()
    }

    fn git_exec_surface(&self) -> Option<GitExecView<'_>> {
        if self.names_one_file || self.folder.scan_root() != self.folder.root() {
            return None;
        }
        Some(GitExecView {
            root: self.stands_in.as_ref().map_or(self.folder.root(), |_| self.git_folder()).to_path_buf(),
            max_file_bytes: u64::try_from(self.options.max_file_bytes).unwrap_or(0),
            surface: self.what_git_runs()?.clone(),
            disk: &self.disk,
        })
    }

    fn record_unread(&self, why: String) {
        self.folder.gaps().record_unread(why);
    }

    fn git_history(&self) -> Option<HistoryView<'_>> {
        let history = self.history.as_ref()?;
        Some(HistoryView { history, merge_scope: self.merge_scope.clone(), exclude_dirs: Coverage::committed_left_out(&self.options).into_iter().collect() })
    }

    fn record_history_note(&self, note: HistoryNote) {
        self.notes.keep(note, self.folder.gaps());
    }

    fn installed_place(&self) -> Option<&ScanPlace> {
        Some(&self.installed)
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
        self.names_one_file
    }

    fn lockfiles_beside(&self) -> Vec<FilePath> {
        self.lockfiles_beside.clone()
    }

    fn root_folder(&self) -> Option<&Path> {
        Some(self.folder.root())
    }

    fn record_coverage_note(&self, note: String) {
        self.folder.gaps().record_coverage_note_once(note);
    }
}

impl LocalTarget<'_> {
    /// Read what git would execute for the target's repository, None for a folder that is none.
    pub(super) fn what_git_runs(&self) -> Option<&ExecSurface> {
        let read = || match (self.git?, self.history_at.as_ref().map(|at| &at.settings_of)) {
            (GitAccess { git, pass, .. }, Some(SettingsOf::ACheckout(stands_in))) => read_exec_surface_with(git, pass, self.git_folder(), stands_in),
            (GitAccess { git, pass, .. }, _) => read_exec_surface(git, pass, self.git_folder()),
        };
        self.exec_surface.get_or_init(read).as_ref()
    }
}
