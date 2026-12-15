//! Tests for reading one round of the versions a repository stores: which version each round
//! reads, its bytes and text, Git LFS objects, and what could not be read.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod stored_repositories;
}

use std::collections::BTreeMap;
use std::fs;

use saw_detect::matchers::symlink::Links;
use saw_detect::matchers::{FileError, MatchedFinding, Matcher, MatcherError, Target, finding_of};
use saw_detect::signatures::Signature;
use saw_engine::examiner::matcher_runs::{Examined, run_matchers};
use saw_engine::examiner::matchers::MatcherSet;
use saw_engine::examiner::stored_versions::StoredVersions;
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_git::own_view::OwnView;
use saw_git::stored::versions_by_path;
use saw_platform::sandbox::Isolated;
use saw_utils::json::reading::loads;
use support::stored_repositories::{Repository, lfs_pointer};

const TRUNCATION_MARKER: &str = "\n/*\u{2026}stayawake-truncated\u{2026}*/\n";

fn versions(repository: &Repository) -> Vec<(String, Vec<String>)> {
    versions_by_path(&OwnView::new(&repository.git, None, &repository.root), 200_000, true).0
}

#[test]
fn each_round_reads_one_stored_version_of_each_path() {
    let isolated = Isolated::new("versions-rounds").unwrap();
    let repository = Repository::new(&isolated);
    repository.commit(&[("a.txt", "one\n"), ("b.txt", "only\n")]);
    repository.commit(&[("a.txt", "two\n")]);
    let stored = versions(&repository);
    let access = repository.access();
    let options = repository.options(1000);
    let first = StoredVersions::round(&repository.root, access, &options, &stored, 0, BTreeMap::new());
    let second = StoredVersions::round(&repository.root, access, &options, &stored, 1, BTreeMap::new());
    let third = StoredVersions::round(&repository.root, access, &options, &stored, 2, BTreeMap::new());
    assert_eq!((first.files(), first.len()), (vec!["a.txt".to_string(), "b.txt".to_string()], 2));
    assert_eq!(second.paths(), ["a.txt"]);
    assert!(third.is_empty());
    let read: Vec<String> = [&first, &second].iter().filter_map(|round| round.read_text("a.txt")).collect();
    assert_eq!(read.iter().map(String::as_str).collect::<std::collections::BTreeSet<_>>(), ["one\n", "two\n"].into());
    assert_eq!(first.read_bytes("b.txt", Some(2)), Some(b"on".to_vec()));
    assert_eq!(first.source_windows("b.txt"), [(0, "only\n".to_string())]);
    assert!(first.read_text("missing.txt").is_none() && first.read_errors().is_empty());
}

#[test]
fn a_version_over_the_size_limit_is_read_at_both_ends_and_in_windows() {
    let isolated = Isolated::new("versions-oversized").unwrap();
    let repository = Repository::new(&isolated);
    let text = format!("{}{}", "a\n".repeat(60), "end\n");
    repository.commit(&[("big.js", &text)]);
    let stored = versions(&repository);
    let round = StoredVersions::round(&repository.root, repository.access(), &repository.options(40), &stored, 0, BTreeMap::new());
    assert!(round.read_bytes("big.js", None).is_none());
    let read = round.read_text("big.js").unwrap();
    assert!(read.starts_with(&"a\n".repeat(10)) && read.ends_with("a\nend\n") && read.contains(TRUNCATION_MARKER));
    let windows = round.source_windows("big.js");
    assert!(windows.len() > 1 && windows.last().unwrap().1.ends_with("end\n"));
    assert!(round.read_errors().is_empty());
}

#[test]
fn a_version_git_cannot_read_is_recorded_by_its_path() {
    let isolated = Isolated::new("versions-missing").unwrap();
    let repository = Repository::new(&isolated);
    repository.commit(&[("a.txt", "one\n")]);
    let missing = vec![("gone.txt".to_string(), vec!["1".repeat(40)])];
    let round = StoredVersions::round(&repository.root, repository.access(), &repository.options(1000), &missing, 0, BTreeMap::new());
    assert!(round.read_bytes("gone.txt", None).is_none());
    assert_eq!(round.read_errors(), ["gone.txt"]);
}

#[test]
fn a_pointer_to_a_git_lfs_object_kept_elsewhere_is_named() {
    let isolated = Isolated::new("versions-lfs-elsewhere").unwrap();
    let repository = Repository::new(&isolated);
    let pointer = lfs_pointer(b"kept on a server\n");
    repository.commit(&[("blob.bin", &pointer)]);
    let stored = versions(&repository);
    let round = StoredVersions::round(&repository.root, repository.access(), &repository.options(1000), &stored, 0, BTreeMap::new());
    assert_eq!(round.read_text("blob.bin"), Some(pointer));
    assert_eq!(round.kept_elsewhere(), ["blob.bin".to_string()].into());
    assert!(round.beside().is_none());
}

#[test]
fn a_git_lfs_object_kept_here_is_read_in_place_of_its_pointer() {
    let isolated = Isolated::new("versions-lfs-held").unwrap();
    let repository = Repository::new(&isolated);
    let body = b"the object's own bytes\n";
    repository.keep_lfs_object(body);
    let pointer = lfs_pointer(body);
    repository.commit(&[("pure.bin", &pointer), ("extra.bin", &format!("{pointer}note extra\n"))]);
    let stored = versions(&repository);
    let round = StoredVersions::round(&repository.root, repository.access(), &repository.options(1000), &stored, 0, BTreeMap::new());
    assert_eq!(round.read_bytes("pure.bin", None), Some(body.to_vec()));
    assert_eq!(round.read_bytes("extra.bin", None), Some(body.to_vec()));
    assert!(round.kept_elsewhere().is_empty());
    let beside = round.beside().unwrap();
    assert_eq!(beside.files(), ["extra.bin"]);
    assert_eq!(beside.read_text("extra.bin"), Some(format!("{pointer}note extra\n")));
    assert_eq!(beside.git_history().unwrap().merge_scope, Some(Vec::new()));
}

#[test]
fn a_round_names_its_links_and_reads_no_checkout() {
    let isolated = Isolated::new("versions-target").unwrap();
    let repository = Repository::new(&isolated);
    repository.commit(&[("a.txt", "one\n")]);
    fs::write(repository.root.join("a.txt"), "changed on disk\n").unwrap();
    let links = BTreeMap::from([("tools/run".to_string(), vec!["../../.ssh/authorized_keys".to_string()])]);
    let stored = versions(&repository);
    let round = StoredVersions::round(&repository.root, repository.access(), &repository.options(1000), &stored, 0, links.clone());
    assert_eq!(round.links(), Links::Stored(links));
    assert_eq!(round.read_text("a.txt").as_deref(), Some("one\n"));
    assert!(round.git_exec_surface().is_none() && round.installed_place().is_none() && !round.names_one_file());
    assert_eq!(round.git_history().unwrap().merge_scope, None);
    assert!(round.unnarrowed().is_none());
    round.set_aside("a.txt".into());
    assert!(round.files().is_empty() && round.read_text("a.txt").is_none());
    assert_eq!(round.paths(), ["a.txt"]);
}

/// A matcher that finds every file it reads, and cannot read one of them.
struct FindsEach {
    unreadable: &'static str,
}

impl Matcher for FindsEach {
    fn handles(&self) -> &'static str {
        "content"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        target.record_unread("content started".into());
        let mut found = Vec::new();
        for file in target.files() {
            if file == self.unreadable {
                return Err(MatcherError::Unreadable { path: file, error: FileError::Json(loads("{").unwrap_err()) });
            }
            found.push(MatchedFinding { finding: finding_of(&signatures[0], &file), matched_text: None });
        }
        Ok(found)
    }
}

#[test]
fn a_matcher_sets_aside_a_version_it_fails_to_read_and_runs_again() {
    let isolated = Isolated::new("versions-matchers").unwrap();
    let repository = Repository::new(&isolated);
    repository.commit(&[("a.js", "x\n"), ("b.json", "{\n"), ("c.js", "y\n")]);
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let signatures = policy.signatures().only(|name| name == "content");
    let stored = versions(&repository);
    let round = StoredVersions::round(&repository.root, repository.access(), &repository.options(1000), &stored, 0, BTreeMap::new());
    let found = run_matchers(&round, &MatcherSet::new(vec![Box::new(FindsEach { unreadable: "b.json" })]), &signatures);
    let paths: Vec<String> = found.by_matcher["content"].iter().map(|finding| finding.path.with_surrogates_replaced()).collect();
    assert_eq!((found.order, paths), (vec!["content".to_string()], vec!["a.js".to_string(), "c.js".to_string()]));
    let errors = round.read_errors();
    assert_eq!(errors.iter().filter(|error| *error == "content started").count(), 1);
    assert!(errors.iter().any(|error| error.starts_with("content: b.json: ")) && round.is_set_aside("b.json"));
}
