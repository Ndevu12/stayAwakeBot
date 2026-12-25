//! The autorun monitor: the baseline across runs, the grading of start-up entries, and the audit
//! probe that ties them together.

use std::path::{Path, PathBuf};

use saw_domains::host::autorun::baseline::{load_baseline, BaselineStatus, BaselineStore};
use saw_domains::host::autorun::entry::{AutorunEntry, DirectoryListing, LAUNCH_AGENT};
use saw_domains::host::autorun::grade::{contradicts_its_name, shell_command_lines, AttributionFacts, ContentJudges, SawHookScripts, FOOTHOLD_ID, REVIEW_ID};
use saw_domains::host::autorun::{check_autorun, AutorunSources, BASELINE_TAMPERED_ID, BASELINE_UNSAVED_ID};
use saw_domains::host::models::{ids_of, SCRATCH_ROOTS};
use saw_platform::files::{Disk, LocalDisk};
use saw_platform::sandbox::Isolated;

struct Unattributed;

impl AttributionFacts for Unattributed {
    fn attributed(&self) -> bool {
        false
    }
    fn signed(&self) -> Option<bool> {
        None
    }
    fn exec_class(&self) -> &str {
        "trusted"
    }
}

struct NoHooks;

impl SawHookScripts for NoHooks {
    fn is_pristine(&self, _script: &str) -> bool {
        true
    }
    fn claims_ours(&self, _script: &str) -> bool {
        false
    }
    fn in_managed_dir(&self, _path: &Path) -> bool {
        false
    }
}

/// The disk confined to a sandbox: a path outside the sandbox's root reads like a missing file, and
/// the audit never looks at the host for an entry that names a host path.
struct SandboxedDisk {
    local: LocalDisk,
    root: PathBuf,
}

impl SandboxedDisk {
    fn inside(&self, path: &Path) -> bool {
        self.local.expand_user(path).starts_with(&self.root)
    }
}

impl Disk for SandboxedDisk {
    fn real_path(&self, path: &Path) -> PathBuf {
        if self.inside(path) { self.local.real_path(path) } else { path.to_path_buf() }
    }
    fn expand_user(&self, path: &Path) -> PathBuf {
        self.local.expand_user(path)
    }
    fn home(&self) -> PathBuf {
        self.local.home()
    }
    fn size(&self, path: &Path) -> Option<u64> {
        self.inside(path).then(|| self.local.size(path)).flatten()
    }
    fn is_regular_file(&self, path: &Path) -> bool {
        self.inside(path) && self.local.is_regular_file(path)
    }
    fn read_regular_text(&self, path: &Path) -> Option<String> {
        self.inside(path).then(|| self.local.read_regular_text(path)).flatten()
    }
    fn others_may_write(&self, path: &Path) -> bool {
        self.inside(path) && self.local.others_may_write(path)
    }
    fn user_may_write(&self, path: &Path) -> bool {
        self.inside(path) && self.local.user_may_write(path)
    }
}

/// A sandboxed disk that gives one fixed answer to whether this account may write anywhere.
struct WritableAnswer {
    sandboxed: SandboxedDisk,
    writable: bool,
}

impl Disk for WritableAnswer {
    fn real_path(&self, path: &Path) -> PathBuf {
        self.sandboxed.real_path(path)
    }
    fn expand_user(&self, path: &Path) -> PathBuf {
        self.sandboxed.expand_user(path)
    }
    fn home(&self) -> PathBuf {
        self.sandboxed.home()
    }
    fn size(&self, path: &Path) -> Option<u64> {
        self.sandboxed.size(path)
    }
    fn is_regular_file(&self, path: &Path) -> bool {
        self.sandboxed.is_regular_file(path)
    }
    fn read_regular_text(&self, path: &Path) -> Option<String> {
        self.sandboxed.read_regular_text(path)
    }
    fn others_may_write(&self, path: &Path) -> bool {
        self.sandboxed.others_may_write(path)
    }
    fn user_may_write(&self, _path: &Path) -> bool {
        self.writable
    }
}

fn sandboxed_disk(isolated: &Isolated) -> SandboxedDisk {
    SandboxedDisk { local: LocalDisk::new(isolated.sandbox().env().home()), root: isolated.root().to_path_buf() }
}

fn agent(home: &Path, name: &str, argv: &[&str]) -> AutorunEntry {
    let mut entry = AutorunEntry::new(LAUNCH_AGENT, home.join(name));
    entry.argv = argv.iter().map(|word| word.to_string()).collect();
    entry
}

fn audit(isolated: &Isolated, entries: Vec<AutorunEntry>) -> Vec<String> {
    let disk = sandboxed_disk(isolated);
    let no_shapes = |_: &AutorunEntry| Ok(Vec::new());
    let judges = ContentJudges { saw_hooks: &NoHooks, windows_shapes: &no_shapes, disk: &disk };
    let enumerate = move |_: &mut DirectoryListing| (entries.clone(), Vec::new());
    let attribute = |_: &AutorunEntry| Unattributed;
    let sources = AutorunSources { enumerate: &enumerate, attribute: &attribute };
    let issues = check_autorun(&sources, &judges, &BaselineStore::for_environment(isolated.sandbox().env())).expect("patterns answer");
    ids_of(&issues).into_iter().map(str::to_string).collect()
}

#[test]
fn a_first_run_is_quiet_and_a_new_entry_on_the_next_run_is_reviewed() {
    let isolated = Isolated::new("autorun-novelty").expect("sandbox");
    let home = isolated.sandbox().env().home();
    let known = agent(&home, "known.plist", &["/usr/bin/true"]);
    assert!(audit(&isolated, vec![known.clone()]).is_empty());
    let fresh = agent(&home, "fresh.plist", &["/usr/bin/env"]);
    assert_eq!(audit(&isolated, vec![known, fresh]), vec![REVIEW_ID]);
}

#[test]
fn a_command_run_from_a_scratch_folder_is_a_foothold_on_the_first_run() {
    let isolated = Isolated::new("autorun-scratch").expect("sandbox");
    let home = isolated.sandbox().env().home();
    let scratch_payload = format!("{}/.x/run", SCRATCH_ROOTS[0]);
    assert_eq!(audit(&isolated, vec![agent(&home, "x.plist", &["/bin/bash", "-l", "-c", &scratch_payload])]), vec![FOOTHOLD_ID]);
}

#[test]
fn a_changed_baseline_file_reads_as_tampered_and_is_reported() {
    let isolated = Isolated::new("autorun-tampered").expect("sandbox");
    let home = isolated.sandbox().env().home();
    audit(&isolated, vec![agent(&home, "a.plist", &["/usr/bin/true"])]);
    let store = BaselineStore::for_environment(isolated.sandbox().env());
    let text = std::fs::read_to_string(&store.path).expect("baseline written");
    std::fs::write(&store.path, text.replace("launch-agent", "systemd-user")).expect("rewrite");
    assert_eq!(load_baseline(&store).status, BaselineStatus::Tampered);
    assert_eq!(audit(&isolated, vec![]), vec![BASELINE_TAMPERED_ID]);
}

#[test]
fn a_baseline_that_is_not_utf8_reads_as_corrupt_where_main_stops_the_check() {
    let isolated = Isolated::new("autorun-corrupt").expect("sandbox");
    let store = BaselineStore { path: isolated.file("baseline.json", b"{\"version\": 2, \xff}").expect("file"), ephemeral: false };
    assert_eq!(load_baseline(&store).status, BaselineStatus::Corrupt);
}

#[test]
fn an_audit_that_cannot_write_its_baseline_says_so() {
    let isolated = Isolated::new("autorun-unsaved").expect("sandbox");
    let blocker = isolated.file("blocker", b"a file, not a folder").expect("file");
    let mut variables = isolated.sandbox().env().variables().clone();
    variables.insert("SAW_AUTORUN_BASELINE".to_string(), blocker.join("baseline.json").display().to_string());
    let env = saw_platform::env::Environment::from_variables(variables);
    let store = BaselineStore::for_environment(&env);
    assert_eq!(store.path, blocker.join("baseline.json"));
    let disk = sandboxed_disk(&isolated);
    let no_shapes = |_: &AutorunEntry| Ok(Vec::new());
    let judges = ContentJudges { saw_hooks: &NoHooks, windows_shapes: &no_shapes, disk: &disk };
    let enumerate = |_: &mut DirectoryListing| (Vec::new(), Vec::new());
    let attribute = |_: &AutorunEntry| Unattributed;
    let issues = check_autorun(&AutorunSources { enumerate: &enumerate, attribute: &attribute }, &judges, &store).expect("patterns answer");
    assert_eq!(ids_of(&issues), vec![BASELINE_UNSAVED_ID]);
}

#[test]
fn a_heredoc_body_is_data_and_an_unterminated_one_is_read_as_commands() {
    let lines = shell_command_lines("cat <<EOF\n/srv/data\nEOF\n/srv/run").expect("patterns answer");
    assert!(lines.contains(&"/srv/run".to_string()) && !lines.contains(&"/srv/data".to_string()));
    let open = shell_command_lines("cat <<EOF\n/srv/data").expect("patterns answer");
    assert!(open.contains(&"/srv/data".to_string()));
}

#[test]
fn whether_a_vendor_named_entry_runs_a_writable_path_is_asked_of_the_injected_disk() {
    let isolated = Isolated::new("autorun-may-write").expect("sandbox");
    let home = isolated.sandbox().env().home();
    let program = isolated.file("home/bin/agent", b"#!/bin/sh\n").expect("file");
    let entry = agent(&home, "com.google.updater.plist", &[&program.display().to_string()]);
    let answer = |writable| contradicts_its_name(&entry, &WritableAnswer { sandboxed: sandboxed_disk(&isolated), writable });
    assert_eq!(answer(true).as_deref(), Some("claims google but runs a path anyone can write"));
    assert_eq!(answer(false), None);
}
