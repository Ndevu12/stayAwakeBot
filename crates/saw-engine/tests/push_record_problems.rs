//! Tests for the push records saw cannot read or write: each read as empty with the problem said, or
//! refused with why it was not written.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::rc::Rc;

use saw_engine::ledger::push_record::{LoadProblem, Loaded, MAX_RECORD_NESTING, PushRecord, SaveError, UnreadableRecord};
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, PolicyFingerprint, PolicyRequest, Switches, resolve};
use saw_platform::env::{Environment, XDG_CACHE_HOME};
use saw_git::owned_repository::make_owned_repository;
use saw_git::{Folders, Git, own};
use saw_engine::records::{NOT_KEPT, Records};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::stores::Stores;
use saw_utils::data_value::{Shared, Value};

/// Python 3.11's recursion limit, which each nested array and object counts against, with every frame above the call.
const PYTHON_3_11_RECURSION_LIMIT: usize = 1000;
/// The most frames allowed above main's record load.
const FRAMES_ABOVE_MAIN_S_LOAD: usize = 200;
/// The deepest record saw writes: the record, its unlisted list, a commit and its parents.
const DEEPEST_RECORD_SAW_WRITES: usize = 4;

struct Shelf {
    isolated: Isolated,
    git: Git,
    folder: PathBuf,
    record: PathBuf,
    policy: PolicyFingerprint,
}

impl Shelf {
    fn new(name: &str, cache: &str) -> Shelf {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let mut inherited: BTreeMap<String, String> = isolated.sandbox().env().variables().clone();
        inherited.insert(XDG_CACHE_HOME.into(), isolated.root().join(cache).display().to_string());
        let environment = Environment::from_variables(inherited.clone());
        let stores = Stores::new(&environment);
        let record = stores.push_record(&isolated.folder("checkout/.git").unwrap());
        let config = isolated.root().join("policy.yml");
        fs::write(&config, "settings:\n  max_file_bytes: 1000\n").unwrap();
        let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the current repository", switches: Switches::default() };
        let build = BuildIdentity::from_commit(&"1".repeat(40)).unwrap();
        let policy = resolve(&request).policy.expect("a policy").fingerprint(&build, &AdvisoryDatabase::Absent).unwrap();
        Shelf { git: Git::new(folders, saw_platform::env::os_variables_from(&inherited)), folder: stores.records_folder(), record, policy, isolated }
    }

    fn records(&self) -> Records<'_> {
        Records::new(&self.folder, &self.git)
    }

    fn load(&self) -> Loaded {
        PushRecord::load(&self.records(), self.record.clone(), Some(&self.policy))
    }

    fn seed(&self, written: &[u8]) {
        fs::create_dir_all(self.record.parent().unwrap()).unwrap();
        fs::write(&self.record, written).unwrap();
    }

    fn nested(&self, depth: usize) -> String {
        let inner = depth - 3;
        format!(r#"{{"policy": "{}", "verified": ["k1"], "pending": [{{"path": "a", "oid": "o", "commit": "c", "x": {}{}}}]}}"#, self.policy.as_text(), "[".repeat(inner), "]".repeat(inner))
    }
}

fn unreadable(loaded: &Loaded) -> Option<UnreadableRecord> {
    match loaded.problem {
        Some(LoadProblem::Unreadable(reason)) => Some(reason),
        _ => None,
    }
}

fn is_empty(loaded: &Loaded) -> bool {
    loaded.record.verified_count() == 0 && loaded.record.pending.is_empty() && loaded.record.unlisted.is_empty()
}

#[test]
fn a_record_not_there_reads_empty_with_nothing_to_say() {
    let shelf = Shelf::new("absent", "cache");
    let loaded = shelf.load();
    assert!(loaded.problem.is_none() && is_empty(&loaded));
}

#[test]
fn each_record_that_cannot_be_read_reads_empty_and_says_why() {
    let shelf = Shelf::new("unreadable", "cache");
    let one_past_the_limit = shelf.nested(MAX_RECORD_NESTING + 1);
    let cases: [(&[u8], UnreadableRecord); 5] = [
        (b"{\"pending\": [{\"path\": \"\xff\", \"oid\": \"o\", \"commit\": \"c\"}]}", UnreadableRecord::NotText),
        (b"{not json", UnreadableRecord::NotJson),
        (b"", UnreadableRecord::NotJson),
        (b"[1, 2]", UnreadableRecord::NotAnObject),
        (one_past_the_limit.as_bytes(), UnreadableRecord::TooDeep),
    ];
    for (written, reason) in cases {
        shelf.seed(written);
        let loaded = shelf.load();
        assert_eq!(unreadable(&loaded), Some(reason), "{:?}", String::from_utf8_lossy(&written[..written.len().min(80)]));
        assert!(is_empty(&loaded));
    }
}

#[test]
fn a_record_at_the_nesting_limit_loads() {
    let shelf = Shelf::new("at-the-limit", "cache");
    shelf.seed(shelf.nested(MAX_RECORD_NESTING).as_bytes());
    let loaded = shelf.load();
    assert!(loaded.problem.is_none());
    assert_eq!((loaded.record.verified_count(), loaded.record.pending.len()), (1, 1));
}

#[test]
fn the_nesting_limit_stays_well_below_the_shallowest_main_reads_and_above_what_saw_writes() {
    let shallowest_main_reads = PYTHON_3_11_RECURSION_LIMIT - FRAMES_ABOVE_MAIN_S_LOAD;
    assert!(MAX_RECORD_NESTING * 4 <= shallowest_main_reads, "{MAX_RECORD_NESTING}");
    assert!(MAX_RECORD_NESTING >= DEEPEST_RECORD_SAW_WRITES * 4, "{MAX_RECORD_NESTING}");
}

#[test]
fn a_record_saw_cannot_open_or_that_is_a_folder_says_how_the_read_failed() {
    let shelf = Shelf::new("read-failed", "cache");
    shelf.seed(shelf.nested(4).as_bytes());
    fs::set_permissions(&shelf.record, fs::Permissions::from_mode(0o000)).unwrap();
    let readable_despite_its_mode = fs::File::open(&shelf.record).is_ok();
    let shut = shelf.load();
    fs::set_permissions(&shelf.record, fs::Permissions::from_mode(0o600)).unwrap();
    if !readable_despite_its_mode {
        assert_eq!(unreadable(&shut), Some(UnreadableRecord::ReadFailed(ErrorKind::PermissionDenied)));
        assert!(is_empty(&shut));
    }
    fs::remove_file(&shelf.record).unwrap();
    fs::create_dir(&shelf.record).unwrap();
    assert_eq!(unreadable(&shelf.load()), Some(UnreadableRecord::ReadFailed(ErrorKind::IsADirectory)));
}

#[test]
fn a_record_at_a_link_reads_empty_says_so_and_is_never_written_through() {
    let shelf = Shelf::new("link", "cache");
    let elsewhere = shelf.isolated.root().join("elsewhere.json");
    fs::write(&elsewhere, shelf.nested(4)).unwrap();
    fs::create_dir_all(shelf.record.parent().unwrap()).unwrap();
    symlink(&elsewhere, &shelf.record).unwrap();
    let loaded = shelf.load();
    assert_eq!(unreadable(&loaded), Some(UnreadableRecord::Link));
    assert!(is_empty(&loaded));
    assert!(matches!(loaded.record.save(&shelf.records()), Err(SaveError::NotWritten(_))));
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), shelf.nested(4));
}

#[test]
fn a_record_folder_saw_cannot_write_in_says_the_record_was_not_written() {
    let shelf = Shelf::new("read-only", "cache");
    let folder = shelf.record.parent().unwrap();
    fs::create_dir_all(folder).unwrap();
    fs::set_permissions(folder, fs::Permissions::from_mode(0o500)).unwrap();
    let writable_despite_its_mode = fs::write(folder.join("probe"), "x").is_ok();
    let saved = shelf.load().record.save(&shelf.records());
    fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    if !writable_despite_its_mode {
        assert!(matches!(saved, Err(SaveError::NotWritten(_))), "{saved:?}");
        assert!(!shelf.record.exists());
    }
}

#[test]
fn a_record_saw_keeps_inside_a_repository_is_not_kept() {
    let shelf = Shelf::new("inside", "work/cache");
    let work = shelf.isolated.folder("work").unwrap();
    own(&work);
    make_owned_repository(&shelf.git, &work).unwrap();
    let loaded = shelf.load();
    assert!(matches!(loaded.problem, Some(LoadProblem::NotKept(_))));
    let refused = loaded.record.save(&shelf.records()).unwrap_err();
    assert!(matches!(refused, SaveError::NotKept(_)));
    assert_eq!(refused.to_string(), NOT_KEPT);
    assert!(!shelf.record.exists());
}

#[test]
fn an_entry_json_cannot_hold_is_refused_loudly_and_nothing_is_written() {
    let shelf = Shelf::new("not-json", "cache");
    let mut record = shelf.load().record;
    record.unlisted = vec![Value::Set(Shared::filled(vec![]))];
    assert!(matches!(record.save(&shelf.records()), Err(SaveError::NotJson { which: "unlisted" })));
    record.pending = vec![Value::map(vec![(Value::Text("path".into()), Value::Bytes(Rc::from(&b"a"[..])))])];
    let refused = record.save(&shelf.records()).unwrap_err();
    assert!(matches!(refused, SaveError::NotJson { which: "pending" }));
    assert!(refused.to_string().contains("pending list cannot be written as JSON"), "{refused}");
    assert!(!shelf.record.exists());
}
