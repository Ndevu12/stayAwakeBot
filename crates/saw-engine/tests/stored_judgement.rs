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
