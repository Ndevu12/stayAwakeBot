//! Tests for judging every version a repository's history stores, by blob.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod judged_scans;
    pub mod real_repositories;
}

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_model::finding::Confidence;
use saw_platform::deadline::Deadline;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;
use support::judged_scans::loader_line;
use support::real_repositories::{as_typed, committed, git};

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

/// Auditors none of which is installed.
struct NoneInstalled;

impl AuditorPrograms for NoneInstalled {
    fn installed(&self, _name: &str) -> bool {
        false
    }

    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        false
    }

    fn printed(&self, _argv: &[String], _folder: &Path) -> Option<Vec<u8>> {
        None
    }
}

#[test]
fn every_stored_version_is_judged_and_named_by_blob_with_every_path_and_a_carrier_marked() {
    let isolated = Isolated::new("stored-judgement").unwrap();
    let repo = as_typed(isolated.folder("repo").unwrap());
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(repo.join("app")).unwrap();
    committed(&isolated, &repo, &[("README.md", "clean\n")], "start");
    let copied = format!("{}\n", loader_line());
    committed(&isolated, &repo, &[("app/run.js", &loader_line()), ("app/copy.js", &copied), ("app/other.js", &copied), (".gitignore", "node_modules/\ntemp_auto_push.bat\n")], "update");
    let ignore_lines = git(&isolated, &repo, &["rev-parse", "HEAD:.gitignore"]);
    let deep = git(&isolated, &repo, &["rev-parse", "HEAD:app/run.js"]);
    let twice = git(&isolated, &repo, &["rev-parse", "HEAD:app/copy.js"]);
    for version in 0..22 {
        committed(&isolated, &repo, &[("app/run.js", &format!("export const version = {version};\n"))], "work");
    }
    git(&isolated, &repo, &["rm", "-q", "app/copy.js", "app/other.js"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "clean"]);

    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    let judged = session.local_run(&policy, false).stored_judgement(&repo);

    assert!(judged.enumerated && judged.unread.is_empty(), "{judged:?}");
    let mut expected = vec![deep.as_str(), twice.as_str(), ignore_lines.as_str()];
    expected.sort();
    assert_eq!(judged.blobs.iter().map(|blob| blob.blob.as_str()).collect::<Vec<_>>(), expected);
    let paths_of = |id: &str| judged.blobs.iter().find(|blob| blob.blob == id).map(|blob| blob.paths.clone()).unwrap_or_default();
    assert_eq!(paths_of(&deep), BTreeSet::from(["app/run.js".to_string()]));
    assert_eq!(paths_of(&twice), BTreeSet::from(["app/copy.js".to_string(), "app/other.js".to_string()]));
    for blob in &judged.blobs {
        assert!(blob.findings.iter().any(|finding| finding.confidence == Confidence::Confirmed && !finding.signature_id.is_empty()), "{blob:?}");
        assert_eq!(blob.findings.iter().all(|finding| finding.carrier), blob.blob == ignore_lines, "{blob:?}");
    }
}

#[test]
fn a_git_lfs_pointer_whose_content_the_repository_does_not_hold_is_unread() {
    let isolated = Isolated::new("stored-judgement-lfs").unwrap();
    let repo = as_typed(isolated.folder("repo").unwrap());
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    let pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n";
    fs::create_dir_all(repo.join("assets")).unwrap();
    committed(&isolated, &repo, &[("README.md", "clean\n"), ("assets/big.bin", pointer)], "start");
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    let judged = session.local_run(&policy, false).stored_judgement(&repo);
    assert!(judged.unread.iter().any(|unread| unread.starts_with("assets/big.bin")), "case 1: {judged:?}");
}

/// Judge a repository whose `notes` is first a link into `~/.ssh`, then, when `replaced`, a plain file.
fn judged_link(case: usize, replaced: bool) -> (saw_engine::scan::StoredJudgement, Option<String>, String) {
    let isolated = Isolated::new(&format!("stored-judgement-link-{case}")).unwrap();
    let repo = as_typed(isolated.folder("repo").unwrap());
    git(&isolated, &repo, &["init", "-q", "-b", "main"]);
    committed(&isolated, &repo, &[("README.md", "clean\n")], "start");
    std::os::unix::fs::symlink("/home/dev/.ssh/authorized_keys", repo.join("notes")).unwrap();
    git(&isolated, &repo, &["add", "-A"]);
    git(&isolated, &repo, &["commit", "-q", "-m", "link"]);
    let link = git(&isolated, &repo, &["rev-parse", "HEAD:notes"]);
    let mut plain = None;
    if replaced {
        fs::remove_file(repo.join("notes")).unwrap();
        committed(&isolated, &repo, &[("notes", "plain notes\n")], "plain");
        plain = Some(git(&isolated, &repo, &["rev-parse", "HEAD:notes"]));
    }
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    (session.local_run(&policy, false).stored_judgement(&repo), plain, link)
}

#[test]
fn a_links_finding_stays_on_the_link_and_never_moves_to_a_file_that_replaced_it() {
    let (alone, _, link) = judged_link(1, false);
    assert!(alone.blobs.iter().any(|blob| blob.blob == link && blob.findings.iter().any(|finding| finding.confidence == Confidence::Confirmed)), "case 1: {alone:?}");
    let (replaced, plain, _) = judged_link(2, true);
    let plain = plain.unwrap();
    assert!(replaced.blobs.iter().all(|blob| blob.blob != plain), "case 2: {replaced:?}");
    assert!(replaced.unread.iter().any(|unread| unread.starts_with("notes")), "case 2: {replaced:?}");
}
