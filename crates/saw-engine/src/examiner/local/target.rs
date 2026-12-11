//! The matchers' reading of a local folder.

#[cfg(unix)]
use saw_detect::dependencies::installed::ScanPlace;
use saw_detect::matchers::Target;
use saw_detect::matchers::git_exec_surface::GitExecView;
use saw_detect::matchers::git_history::{HistoryNote, HistoryView};
use saw_detect::matchers::symlink::Links;
use saw_platform::programs::git::exec_surface::read_exec_surface;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{LocalTarget, written};

impl Target for LocalTarget<'_> {
    fn files(&self) -> Vec<String> {
        let listed = match (&self.stored, self.folder.narrowed_names()) {
            (Some(_), Some(narrowed)) => narrowed,
            (Some(tree), None) => tree.files(self.folder.gaps()),
            (None, _) => self.folder.files(),
        };
        listed.into_iter().filter(|name| !self.is_set_aside(name)).collect()
    }

    fn exact_path(&self, path: &str) -> SurrogateText {
        match &self.stored {
            Some(tree) => tree.exact_name(path),
            None => self.folder.exact_name(path),
        }
    }

    fn read_text(&self, path: &str) -> Option<String> {
        match &self.stored {
            _ if self.is_set_aside(path) => None,
            Some(tree) => tree.read_text(path, self.folder.gaps()),
            None => self.folder.read_text(path),
        }
    }

    fn source_windows(&self, path: &str) -> Vec<(u64, String)> {
        match &self.stored {
            _ if self.is_set_aside(path) => Vec::new(),
            Some(tree) => tree.source_windows(path, self.folder.gaps()),
            None => self.folder.source_windows(path),
        }
    }

    fn source_windows_named(&self, path: &SurrogateText) -> Vec<(u64, String)> {
        self.source_windows(&path.with_surrogates_replaced())
    }

    fn read_bytes(&self, path: &str, limit: Option<usize>) -> Option<Vec<u8>> {
        match &self.stored {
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
            root: written(self.folder.root()),
            max_file_bytes: u64::try_from(self.options.max_file_bytes).unwrap_or(0),
            surface: self
                .exec_surface
                .get_or_init(|| self.git.and_then(|access| read_exec_surface(access.git, access.pass, self.folder.root())))
                .clone()?,
            disk: &self.disk,
        })
    }

    fn record_unread(&self, why: String) {
        self.folder.gaps().record_unread(why);
    }

    fn git_history(&self) -> Option<HistoryView<'_>> {
        let history = self.history.as_ref()?;
        Some(HistoryView { history, merge_scope: None, exclude_dirs: self.options.exclude_dirs.iter().cloned().collect() })
    }

    fn record_history_note(&self, note: HistoryNote) {
        match note {
            HistoryNote::MergesLeftUnchecked(note) => self.notes.merges_left_unchecked.borrow_mut().push(note),
            HistoryNote::NotKnownClean(note) => self.folder.gaps().record_coverage_note(note),
            HistoryNote::ReplayUnavailable(warning) => self.notes.replay_warnings.borrow_mut().push(warning),
        }
    }

    #[cfg(unix)]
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

    fn record_coverage_note(&self, note: String) {
        self.folder.gaps().record_coverage_note_once(note);
    }
}
