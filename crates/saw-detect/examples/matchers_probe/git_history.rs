//! Answers a git-history request: runs the evil-merge detector over a real repository and reports
//! its findings with the notes and read errors it leaves.

use std::cell::RefCell;
use std::path::PathBuf;

use serde_json::{Value as Json, json};

use saw_detect::matchers::content::Corroborators;
use saw_detect::matchers::git_history::git::GitHistory;
use saw_detect::matchers::git_history::{GitHistoryMatcher, HistoryNote, HistoryView, Limits};
use saw_detect::matchers::git_exec_surface::GitExecView;
use saw_detect::matchers::symlink::Links;
use saw_detect::matchers::{Matcher, Target};
use saw_detect::signatures::Signatures;
use saw_platform::env::Environment;
use saw_platform::programs::git::{Folders, Git};
use saw_platform::sandbox::Sandbox;
use saw_platform::sandbox::scratch::slug;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::snapshot::texts;

/// A scanned repository: its history, the merges named and what the matcher leaves on it.
struct Repository<'a> {
    history: GitHistory<'a>,
    merge_scope: Option<Vec<String>>,
    exclude_dirs: Vec<String>,
    read_errors: RefCell<Vec<String>>,
    notes: RefCell<Vec<String>>,
    merges_left_unchecked: RefCell<Vec<String>>,
    replay_warnings: RefCell<Vec<String>>,
}

impl Target for Repository<'_> {
    fn files(&self) -> Vec<String> {
        Vec::new()
    }

    fn read_text(&self, _path: &str) -> Option<String> {
        None
    }

    fn source_windows(&self, _path: &str) -> Vec<(u64, String)> {
        Vec::new()
    }

    fn source_windows_named(&self, _path: &SurrogateText) -> Vec<(u64, String)> {
        Vec::new()
    }

    fn read_bytes(&self, _path: &str, _limit: Option<usize>) -> Option<Vec<u8>> {
        None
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
        self.read_errors.borrow_mut().push(why);
    }

    fn git_history(&self) -> Option<HistoryView<'_>> {
        Some(HistoryView { history: &self.history, merge_scope: self.merge_scope.clone(), exclude_dirs: self.exclude_dirs.clone() })
    }

    fn record_history_note(&self, note: HistoryNote) {
        match note {
            HistoryNote::MergesLeftUnchecked(note) => self.merges_left_unchecked.borrow_mut().push(note),
            HistoryNote::NotKnownClean(note) => self.notes.borrow_mut().push(note),
            HistoryNote::ReplayUnavailable(warning) => self.replay_warnings.borrow_mut().push(warning),
        }
    }

    #[cfg(unix)]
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

    fn record_coverage_note(&self, note: String) {
        let mut notes = self.notes.borrow_mut();
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
}

/// Stand in for main's analysis of a merge-introduced hunk. Takes the hunk and the file before it.
/// Returns a reason for a hunk holding PACKED, else None.
fn stand_in_delta_analysis(delta: &str, baseline: &str) -> Option<String> {
    delta.contains("PACKED").then(|| format!("stand-in packed hunk after {} characters", baseline.chars().count()))
}

/// Read the limits a request sets, main's values elsewhere. Takes the request's limits. Returns them.
fn limits(set: &Json) -> Limits {
    let mut limits = Limits::default();
    let number = |key: &str| set[key].as_u64();
    if let Some(most) = number("most_merges_checked") {
        limits.most_merges_checked = most as usize;
    }
    if let Some(bytes) = number("largest_blob_bytes") {
        limits.largest_blob_bytes = bytes;
    }
    if let Some(bytes) = number("merge_bytes") {
        limits.merge_bytes = bytes;
    }
    if let Some(bytes) = number("scan_bytes") {
        limits.scan_bytes = bytes;
    }
    if let Some(files) = number("scan_files") {
        limits.scan_files = files;
    }
    if let Some(files) = number("parent_files") {
        limits.parent_files = files as usize;
    }
    if let Some(searches) = number("parent_searches") {
        limits.parent_searches = searches as usize;
    }
    limits
}

/// Answer one git-history request. Takes the request and the signatures. Returns the findings, the
/// read errors, the notes and the merges left unchecked, or the error that stopped the scan.
pub fn answer(request: &Json, signatures: &Signatures) -> Json {
    let sandbox = Sandbox::new(Environment::from_process());
    let made = (|| -> std::io::Result<Folders> {
        Ok(Folders { empty_hooks: sandbox.scratch().new_dir("git hooks", None)?, neutral: sandbox.scratch().new_dir("git neutral", None)?.join("dir") })
    })();
    let folders = match made {
        Ok(folders) => folders,
        Err(error) => return json!({"error": error.to_string()}),
    };
    let _ = std::fs::create_dir_all(&folders.neutral);
    let git = Git::new(folders, sandbox.env().variables().clone());
    let repo = PathBuf::from(request["repo"].as_str().unwrap_or_default());
    let exec_sink = request["exec_sink"].as_bool() == Some(true);
    let every: Vec<_> = signatures.every_signature().into_iter().cloned().collect();
    let matcher = GitHistoryMatcher::new(Box::new(stand_in_delta_analysis), Corroborators::new(Box::new(move |_| exec_sink)), every, limits(&request["limits"]));
    let target = Repository {
        history: GitHistory::new(&repo, &git, None, sandbox.scratch()),
        merge_scope: request["merge_scope"].is_array().then(|| texts(&request["merge_scope"])),
        exclude_dirs: texts(&request["exclude_dirs"]),
        read_errors: RefCell::new(Vec::new()),
        notes: RefCell::new(Vec::new()),
        merges_left_unchecked: RefCell::new(Vec::new()),
        replay_warnings: RefCell::new(Vec::new()),
    };
    if request["scratch_blocked"].as_bool() == Some(true) {
        let blocked = sandbox.scratch().root().map(|root| root.join(slug("a borrowed object store")));
        if let Err(error) = blocked.and_then(|blocked| std::fs::write(blocked, b"")) {
            return json!({"error": error.to_string()});
        }
    }
    let served: Vec<_> = signatures.for_matcher("git-history").to_vec();
    let answer = match matcher.scan(&target, &served) {
        Ok(found) => {
            let findings: Vec<Json> = found.into_iter().map(|found| serde_json::to_value(&found.finding).unwrap_or(Json::Null)).collect();
            json!({
                "findings": findings,
                "read_errors": target.read_errors.take(),
                "notes": target.notes.take(),
                "merges_left_unchecked": target.merges_left_unchecked.take(),
                "replay_warnings": target.replay_warnings.take(),
            })
        }
        Err(error) => json!({"error": error.to_string()}),
    };
    drop(target);
    sandbox.scratch().release();
    answer
}
