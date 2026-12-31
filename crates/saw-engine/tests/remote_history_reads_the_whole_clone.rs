//! A history scan of a GitHub repository clones it whole with its pull-request heads and says once
//! when those heads could not be fetched. A scan without history keeps its shallow clone.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::{PULL_HEADS_NOT_READ, RemoteCloning, ScanSession, TargetScan, Unheard};
use saw_git::real_git;
use saw_git::remote::WholeClone;
use saw_platform::deadline::Deadline;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };
const SLUG: &str = "your-org/your-repo";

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

/// Reaches no network: each clone is an empty repository the sandbox's git makes, and the
/// pull-request heads are read as told. Keeps the clone each scan asked for.
struct EmptyGithub {
    environment: BTreeMap<OsString, OsString>,
    program: PathBuf,
    pull_heads_read: bool,
    asked: Mutex<Vec<&'static str>>,
}

impl EmptyGithub {
    /// Make an empty repository where the clone was asked for. Tells whether git made it.
    fn made_empty(&self, destination: &Path) -> bool {
        let asker = FolderAsker { folder: destination.parent().unwrap().to_path_buf(), environment: self.environment.clone(), input: None, timeout: Duration::from_secs(60) };
        let argv = [self.program.display().to_string(), "init".into(), "-q".into(), destination.display().to_string()];
        asker.ask(&argv).is_some_and(|done| done.code == Some(0))
    }
}

impl RemoteCloning for EmptyGithub {
    fn clone_last_commits(&self, _slug: &str, _depth: i64, destination: &Path) -> bool {
        self.asked.lock().unwrap().push("last commits");
        self.made_empty(destination)
    }

    fn clone_whole_with_pull_heads(&self, _slug: &str, destination: &Path) -> Option<WholeClone> {
        self.asked.lock().unwrap().push("whole");
        self.made_empty(destination).then_some(WholeClone { pull_heads_read: self.pull_heads_read })
    }
}

/// Scan the one repository with or without history, its pull-request heads read as told. Gives its scan and the clones asked for.
fn scanned(isolated: &Isolated, history: bool, pull_heads_read: bool) -> (TargetScan, Vec<&'static str>) {
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let switches = Switches { history, no_advisories: true, ..Switches::default() };
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    let mut environment = isolated.sandbox().env().os_variables().clone();
    let program = real_git(&environment).expect("a git on the sandbox's PATH");
    environment.extend([("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_CONFIG_GLOBAL", "/dev/null")].map(|(key, value)| (OsString::from(key), OsString::from(value))));
    let github = EmptyGithub { environment, program, pull_heads_read, asked: Mutex::new(Vec::new()) };
    let mut scans = session.scan_remote_through(&policy, false, &[SLUG.to_string()], &github, &mut Unheard);
    assert_eq!(scans.len(), 1);
    (scans.remove(0), github.asked.into_inner().unwrap())
}

fn notes_of_the_pull_heads(scan: &TargetScan) -> usize {
    scan.result.notes.iter().filter(|note| note.as_str() == Some(PULL_HEADS_NOT_READ)).count()
}

#[test]
fn a_history_scan_clones_whole_and_reads_the_pull_request_heads() {
    let isolated = Isolated::new("remote-history-whole").unwrap();
    let (scan, asked) = scanned(&isolated, true, true);
    assert_eq!(asked, ["whole"]);
    assert!(scan.result.error.is_none(), "{:?}", scan.result);
    assert_eq!(notes_of_the_pull_heads(&scan), 0, "{:?}", scan.result.notes);
}

#[test]
fn pull_request_heads_left_unfetched_are_said_once_and_the_clone_is_still_read() {
    let isolated = Isolated::new("remote-history-refused").unwrap();
    let (scan, asked) = scanned(&isolated, true, false);
    assert_eq!(asked, ["whole"]);
    assert!(scan.result.error.is_none(), "{:?}", scan.result);
    assert_eq!(notes_of_the_pull_heads(&scan), 1, "{:?}", scan.result.notes);
}

#[test]
fn a_scan_without_history_keeps_its_shallow_clone() {
    let isolated = Isolated::new("remote-history-shallow").unwrap();
    let (scan, asked) = scanned(&isolated, false, false);
    assert_eq!(asked, ["last commits"]);
    assert_eq!(notes_of_the_pull_heads(&scan), 0, "{:?}", scan.result.notes);
}
