//! `saw fix amend` clears the checkout it is run in as `saw fix` does: a payload in its git settings
//! and the copies an older fix kept are taken out, whatever became of the history.
#![cfg(unix)]

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_act::amend::history::{CommittedFiles, VersionScan, VersionsScanned};
use saw_act::amend::{AmendReads, GithubReach, amend_repository};
use saw_act::fix::{DependencyChooser, EngineReads, FixEngine, FixParts, FolderScan};
use saw_engine::examiner::checkout::kept_copies::proven;
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_git::pushed::Introduced;
use saw_git::repository_queries::RepositoryQueries;
use saw_model::fix_report::amend_outcome::AmendOutcome;
use saw_platform::deadline::Deadline;
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };
const PAYLOAD: &str = concat!("glo", "bal['_V']='8-12';");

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

/// A history that is never read: the amend stops at the missing origin.
struct NotRead;

impl VersionScan for NotRead {
    fn scan(&self, _repo: &Path, _display: &str, _versions: &[Introduced]) -> VersionsScanned {
        VersionsScanned::default()
    }
}

impl CommittedFiles for NotRead {
    fn scan_commit(&self, _repo: &Path, _commit: &str) -> Option<FolderScan> {
        None
    }

    fn scan_checkout(&self, _repo: &Path, _commit: &str, _files: Vec<PathBuf>) -> Option<FolderScan> {
        None
    }
}

/// A repository in the sandbox with one commit for each version of `run.js`.
fn repository(isolated: &Isolated, versions: &[&str]) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    let run = |args: &[&str]| support::fixture_git(isolated.sandbox().env().os_variables(), &repo, args, &[]);
    run(&["init", "-q", "-b", "main"]);
    for version in versions {
        isolated.file("repo/run.js", version.as_bytes()).unwrap();
        run(&["add", "-A"]);
        run(&["-c", "commit.gpgsign=false", "commit", "-q", "-m", "a version"]);
    }
    repo
}

/// Amend the repository as its operator, offline.
fn amended(isolated: &Isolated, repo: &Path) -> AmendOutcome {
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    let engine = FixEngine::open(&session, &policy).unwrap();
    let (run, options, chooser) = (session.local_run(&policy, false), policy.options(), DependencyChooser::default());
    let settings = engine.settings.taker(session.git(), 2_000_000);
    let parts = FixParts {
        git: session.git(),
        scratch: session.scratch(),
        reads: &EngineReads { run: &run },
        judge: &engine.judge,
        markers: &engine.markers,
        fingerprints: &engine.fingerprints,
        exclude_dirs: &options.exclude_dirs,
        keep: &[],
        max_file_bytes: 2_000_000,
        environment: isolated.sandbox().env(),
        stamp: "2026-01-02-030405",
        settings: &settings,
        chooser: &chooser,
        resolver: None,
        proven_copies: &|root| proven(&RepositoryQueries::new(session.git(), None, root), root),
        cloned_by_saw: false,
    };
    let offline = |_: &Request| -> Result<Response, NetworkError> { panic!("an amend with no origin asks GitHub nothing") };
    let github = GithubReach { fetch: &offline, identity_fallback: None };
    let reads = AmendReads { signatures: policy.signatures(), versions: &NotRead, committed: &NotRead, operator_context: None };
    amend_repository(&parts, repo, "repo", None, &github, &reads, true, false)
}

#[test]
fn a_payload_in_the_checkouts_git_settings_is_taken_out() {
    let isolated = Isolated::new("amend-settings").unwrap();
    let repo = repository(&isolated, &["export const one = 1;\n"]);
    let settings = repo.join(".git/config");
    let before = fs::read_to_string(&settings).unwrap();
    fs::write(&settings, format!("{before}[credential]\n\thelper = store\n\thelper = !node -e \\\"{PAYLOAD}\\\"\n")).unwrap();
    let outcome = amended(&isolated, &repo);
    let after = fs::read_to_string(&settings).unwrap();
    assert!(!after.contains(PAYLOAD) && after.contains("helper = store"), "{after}");
    assert!(!outcome.checkout.is_empty(), "the outcome says what was taken out");
}

#[test]
fn a_copy_an_older_fix_kept_is_removed_once_its_fix_is_committed() {
    let isolated = Isolated::new("amend-copies").unwrap();
    let repo = repository(&isolated, &["export const old = 1;\n", "export const fixed = 1;\n"]);
    let copy = isolated.file("repo/.saw/rollback/run.js", b"export const old = 1;\n").unwrap();
    let outcome = amended(&isolated, &repo);
    assert!(!copy.exists(), "{:?}", outcome.checkout);
    assert!(outcome.checkout.iter().any(|clause| clause.contains("removed 1 file(s) an older `saw fix` kept")), "{:?}", outcome.checkout);
}
