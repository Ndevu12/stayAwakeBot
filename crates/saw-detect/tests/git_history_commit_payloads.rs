//! Tests for the findings of payloads commits wrote, over repositories held in memory.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_detect::matchers::content::Corroborators;
use saw_detect::matchers::git_exec_surface::GitExecView;
use saw_detect::matchers::git_history::{COMMIT_PAYLOAD_VECTOR, GitHistoryMatcher, HistoryNote, HistoryView, Limits};
use saw_detect::matchers::symlink::Links;
use saw_detect::matchers::{FilePath, Matcher, Target};
use saw_detect::signatures::load_signatures;
use saw_git::history::reads::{AddedHunk, Entry, HistoryReads, ObjectReads, Replay, ReplayError, WrittenVersion};
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};

/// A repository held in memory: the folder its objects are stored in, its blobs and the versions its commits wrote.
struct Stored {
    store: &'static str,
    blobs: BTreeMap<String, String>,
    versions: Vec<WrittenVersion>,
}

impl ObjectReads for Stored {
    fn parents(&self, _commit: &str) -> Option<Vec<String>> {
        None
    }

    fn changed_paths(&self, _base: &str, _target: &str, _diff_filter: &str) -> Option<BTreeSet<SurrogateText>> {
        None
    }

    fn added_text(&self, _base: &str, _target: &str, _path: &SurrogateText) -> Option<String> {
        None
    }

    fn added_hunks(&self, _base: &str, _target: &str, _path: &SurrogateText) -> Option<Vec<AddedHunk>> {
        None
    }

    fn merged_with_base(&self, _ours: &str, _base: &str, _theirs: &str) -> Option<String> {
        None
    }

    fn entry_at(&self, _treeish: &str, _path: &SurrogateText) -> Option<Option<Entry>> {
        None
    }

    fn entries_at(&self, _treeish: &str, _paths: Option<&[SurrogateText]>) -> Option<Vec<(SurrogateText, Entry)>> {
        None
    }

    fn blob_text(&self, oid: &str) -> Option<String> {
        self.blobs.get(oid).cloned()
    }

    fn blob_sizes(&self, oids: &[String]) -> Option<BTreeMap<String, u64>> {
        oids.iter().map(|oid| self.blob_text(oid).map(|text| (oid.clone(), text.len() as u64))).collect()
    }

    fn read_blobs(&self, oids: &[String], _largest: u64, _total: u64) -> BTreeMap<String, Vec<u8>> {
        oids.iter().filter_map(|oid| self.blob_text(oid).map(|text| (oid.clone(), text.into_bytes()))).collect()
    }

    fn merge_base(&self, _commits: &[String]) -> String {
        String::new()
    }
}

impl HistoryReads for Stored {
    fn objects(&self) -> &dyn ObjectReads {
        self
    }

    fn is_git_repo(&self) -> bool {
        true
    }

    fn merge_commits(&self) -> Option<Vec<String>> {
        Some(Vec::new())
    }

    fn written_versions(&self) -> Option<Vec<WrittenVersion>> {
        Some(self.versions.clone())
    }

    fn object_store(&self) -> Option<String> {
        Some(self.store.to_string())
    }

    fn replay(&self) -> Result<Box<dyn Replay + '_>, ReplayError> {
        Err(ReplayError::Unavailable("no replay in memory".into()))
    }

    fn blob_id_at(&self, _revision: &str, _path: &str) -> Option<String> {
        None
    }

    fn tree_asked(&self, _revision: &str) -> bool {
        false
    }

    fn author_email(&self, _commit: &str) -> Option<String> {
        None
    }

    fn refs_containing(&self, _commit: &str) -> Option<Vec<String>> {
        None
    }
}

/// A scanned folder whose history is one repository held in memory, keeping what the scan left on it.
struct Scanned<'a> {
    history: &'a Stored,
    unread: RefCell<Vec<String>>,
    notes: RefCell<Vec<HistoryNote>>,
}

impl Target for Scanned<'_> {
    fn files(&self) -> Vec<FilePath> {
        Vec::new()
    }

    fn read_text(&self, _path: &FilePath) -> Option<String> {
        None
    }

    fn source_windows(&self, _path: &FilePath) -> Vec<(u64, String)> {
        Vec::new()
    }

    fn read_bytes(&self, _path: &FilePath, _limit: Option<usize>) -> Option<Vec<u8>> {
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
        self.unread.borrow_mut().push(why);
    }

    fn git_history(&self) -> Option<HistoryView<'_>> {
        Some(HistoryView { history: self.history, merge_scope: None, exclude_dirs: Vec::new() })
    }

    fn record_history_note(&self, note: HistoryNote) {
        self.notes.borrow_mut().push(note);
    }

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

    fn root_folder(&self) -> Option<&Path> {
        None
    }

    fn record_coverage_note(&self, _note: String) {}
}

/// Build a loader's seed variable from parts.
fn payload() -> String {
    format!("var _{}_ab12 = 1;\n", "$")
}

fn version(commit: &str, blob: &str, before: Option<&str>) -> WrittenVersion {
    WrittenVersion { commit: commit.into(), path: SurrogateText::Text("index.js".into()), blob: blob.into(), before: before.map(String::from) }
}

fn stored(store: &'static str, blobs: &[(&str, String)], versions: Vec<WrittenVersion>) -> Stored {
    Stored { store, blobs: blobs.iter().map(|(blob, text)| (blob.to_string(), text.clone())).collect(), versions }
}

/// The git-history matcher over the packaged signatures, and the signatures it is served.
fn matcher() -> (GitHistoryMatcher, Vec<saw_detect::signatures::Signature>) {
    let signatures = load_signatures(None).expect("the packaged signatures load");
    let every = signatures.every_signature().into_iter().cloned().collect();
    let corroborators = Corroborators::new(Box::new(|_: SurrogateStr<'_>| Ok(false)));
    let matcher = GitHistoryMatcher::new(Box::new(|_, _| Ok(None)), corroborators, every, Limits::default());
    (matcher, signatures.for_matcher("git-history").to_vec())
}

/// Scan a repository's history for the commits that wrote a payload, the reads it could not make and its notes.
fn scan(matcher: &GitHistoryMatcher, served: &[saw_detect::signatures::Signature], history: &Stored) -> (Vec<String>, Vec<String>, Vec<HistoryNote>) {
    let target = Scanned { history, unread: RefCell::default(), notes: RefCell::default() };
    let found = matcher.scan(&target, served).expect("the scan runs");
    let commits = found.into_iter().filter(|found| found.finding.vector.as_deref() == Some(COMMIT_PAYLOAD_VECTOR)).filter_map(|found| found.finding.commit_sha).collect();
    let notes = target.notes.take().into_iter().filter(|note| !matches!(note, HistoryNote::ReplayUnavailable(_))).collect();
    (commits, target.unread.take(), notes)
}

#[test]
fn a_repository_missing_an_object_is_not_answered_by_another_repository_with_the_same_history() {
    let (matcher, served) = matcher();
    let versions = vec![version("c1", "b1", None)];
    let whole = stored("/one/objects", &[("b1", payload())], versions.clone());
    let missing = stored("/two/objects", &[], versions);
    assert_eq!(scan(&matcher, &served, &whole).0, vec!["c1".to_string()]);
    let (commits, _, notes) = scan(&matcher, &served, &missing);
    assert!(commits.is_empty(), "{commits:?}");
    assert!(matches!(notes.as_slice(), [HistoryNote::NotKnownClean(_)]), "{notes:?}");
}

#[test]
fn the_same_object_store_asked_again_answers_alike() {
    let (matcher, served) = matcher();
    let history = stored("/one/objects", &[("b1", payload())], vec![version("c1", "b1", None)]);
    assert_eq!(scan(&matcher, &served, &history), scan(&matcher, &served, &history));
}

#[test]
fn an_unreadable_parent_is_noted_only_where_a_payload_needs_it() {
    let (matcher, served) = matcher();
    let versions = vec![version("c1", "b1", Some("gone1")), version("c2", "b2", Some("gone2"))];
    let history = stored("/one/objects", &[("b1", payload()), ("b2", "console.log(1);\n".to_string())], versions);
    let (commits, unread, notes) = scan(&matcher, &served, &history);
    assert!(commits.is_empty(), "{commits:?}");
    assert_eq!(unread, vec!["commit c1: index.js could not be read".to_string()]);
    assert!(notes.is_empty(), "{notes:?}");
}
