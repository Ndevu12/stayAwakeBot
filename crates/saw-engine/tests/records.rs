//! Tests for reading and writing saw's records only outside every git repository.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use saw_platform::env::{Environment, XDG_CACHE_HOME};
use saw_git::owned_repository::make_owned_repository;
use saw_git::{own, Folders, Git, Notice, Pass};
use saw_engine::records::{NotKept, RecordError, Records, NOT_KEPT};
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::{AtALink, Mode};
use saw_platform::sandbox::Isolated;

struct RecordPlaces {
    isolated: Isolated,
    git: Git,
    folder: PathBuf,
}

impl RecordPlaces {
    fn new(name: &str, cache: &str) -> RecordPlaces {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let mut inherited: BTreeMap<String, String> = isolated.sandbox().env().variables().clone();
        inherited.insert(XDG_CACHE_HOME.into(), isolated.root().join(cache).display().to_string());
        let folder = Stores::new(&Environment::from_variables(inherited.clone())).records_folder();
        RecordPlaces { git: Git::new(folders, saw_platform::env::os_variables_from(&inherited)), isolated, folder }
    }

    fn records(&self) -> Records<'_> {
        Records::new(&self.folder, &self.git)
    }

    fn work_tree(&self, relative: &str) -> PathBuf {
        let repo = self.isolated.folder(relative).unwrap();
        own(&repo);
        make_owned_repository(&self.git, &repo).unwrap();
        repo
    }
}

fn not_kept_in(result: Result<(), RecordError>) -> Option<NotKept> {
    match result {
        Err(RecordError::NotKept(not_kept)) => Some(not_kept),
        _ => None,
    }
}

#[test]
fn the_record_folder_is_the_cache_folders_saw_folder() {
    let places = RecordPlaces::new("folder", "cache");
    assert_eq!(places.folder, places.isolated.root().join("cache/saw"));
    assert_eq!(places.records().path(&["push-record", "a.json"]), places.folder.join("push-record").join("a.json"));
    assert_eq!(places.records().folder(), places.folder.as_path());
}

#[test]
fn records_outside_every_repository_are_read_and_written() {
    let places = RecordPlaces::new("kept", "cache");
    let records = places.records();
    let record = records.path(&["push-record", "a.json"]);
    assert!(records.kept().is_ok() && records.kept_for(&record).is_ok());
    records.make_folder(record.parent().unwrap()).unwrap();
    assert!(matches!(records.replace(&record, b"one\r\ntwo\rthree", Mode::Set(0o600), AtALink::Refuse), Ok(())));
    assert_eq!(records.read_back(&record, 64, AtALink::Refuse), Ok(Some(b"one\r\ntwo\rthree".to_vec())));
    assert_eq!(records.read_text(&record).unwrap(), "one\ntwo\nthree");
    assert_eq!(records.read_back(&records.path(&["missing.json"]), 64, AtALink::Refuse), Ok(None));
    assert!(matches!(records.read_text(&records.path(&["missing.json"])), Err(RecordError::Read(_))));
}

#[test]
fn a_record_folder_inside_a_repository_keeps_nothing_and_says_mains_sentence() {
    let places = RecordPlaces::new("inside", "checkout/cache");
    places.work_tree("checkout");
    let records = places.records();
    let record = records.path(&["push-record", "a.json"]);
    assert_eq!((records.kept(), records.kept_for(&record)), (Err(NotKept::default()), Err(NotKept::default())));
    assert!(matches!(records.make_folder(record.parent().unwrap()), Err(RecordError::NotKept(_))));
    assert!(!places.folder.exists());
    assert_eq!(not_kept_in(records.replace(&record, b"x", Mode::Set(0o600), AtALink::Refuse)), Some(NotKept::default()));
    assert_eq!(records.read_back(&record, 64, AtALink::Refuse), Err(NotKept::default()));
    assert!(!places.folder.exists());
    places.isolated.file("checkout/cache/saw/push-record/a.json", b"forged").unwrap();
    let refused = records.read_text(&record).unwrap_err();
    assert!(matches!(refused, RecordError::NotKept(_)));
    assert_eq!(refused.to_string(), NOT_KEPT);
    assert_eq!(NotKept::default().says(), NOT_KEPT);
    assert_eq!(NOT_KEPT.matches(XDG_CACHE_HOME).count(), 2);
}

fn assert_neither_read_nor_written(records: &Records, record: &Path, forged: &Path) {
    assert!(records.kept().is_ok());
    assert_eq!(records.kept_for(record), Err(NotKept::default()));
    assert!(matches!(records.read_text(record), Err(RecordError::NotKept(_))));
    assert_eq!(records.read_back(record, 64, AtALink::FollowTrusted), Err(NotKept::default()));
    assert_eq!(not_kept_in(records.replace(record, b"new", Mode::Set(0o600), AtALink::FollowTrusted)), Some(NotKept::default()));
    assert_eq!(fs::read(forged).unwrap(), b"forged");
}

#[test]
fn a_record_that_is_a_link_into_a_repository_is_neither_read_nor_written() {
    let places = RecordPlaces::new("record-link", "cache");
    places.work_tree("checkout");
    let forged = places.isolated.file("checkout/forged.json", b"forged").unwrap();
    let records = places.records();
    let record = records.path(&["a.json"]);
    fs::create_dir_all(&places.folder).unwrap();
    symlink(&forged, &record).unwrap();
    assert_neither_read_nor_written(&records, &record, &forged);
}

#[test]
fn a_record_folder_linked_into_a_repository_is_neither_read_nor_written() {
    let places = RecordPlaces::new("folder-link", "cache");
    places.work_tree("checkout");
    let forged = places.isolated.file("checkout/records/a.json", b"forged").unwrap();
    let records = places.records();
    fs::create_dir_all(&places.folder).unwrap();
    symlink(forged.parent().unwrap(), records.path(&["push-record"])).unwrap();
    assert_neither_read_nor_written(&records, &records.path(&["push-record", "a.json"]), &forged);
    assert!(matches!(records.make_folder(&records.path(&["push-record", "more"])), Err(RecordError::NotKept(_))));
    assert!(!forged.parent().unwrap().join("more").exists());
}

#[test]
fn whether_records_are_kept_is_asked_anew_each_time() {
    let places = RecordPlaces::new("anew", "cache");
    let records = places.records();
    let record = records.path(&["clean", "a.json"]);
    records.make_folder(record.parent().unwrap()).unwrap();
    assert!(matches!(records.replace(&record, b"before", Mode::Set(0o600), AtALink::Refuse), Ok(())));
    places.work_tree("cache/saw/clean");
    assert!(records.kept().is_ok());
    assert!(records.kept_for(&record).is_err());
    assert_eq!(not_kept_in(records.replace(&record, b"after", Mode::Set(0o600), AtALink::Refuse)), Some(NotKept::default()));
    places.work_tree("cache");
    assert!(records.kept().is_err());
    assert_eq!(fs::read(&record).unwrap(), b"before");
}

#[test]
fn when_git_cannot_answer_not_kept_carries_the_sentence_about_git() {
    let places = RecordPlaces::new("no-git", "cache");
    let git = Git { program: None, ..places.git.clone() };
    let records = Records::new(&places.folder, &git);
    let record = records.path(&["a.json"]);
    let said = "saw: no git was found on PATH, so saw ran no git command. Install git, then run this again; a git stand-in does not count.";
    let not_kept = NotKept { git_notice: Some(Notice { sentence: said.into(), once_per_run: true }) };
    assert_eq!(records.kept(), Err(not_kept.clone()));
    assert_eq!(records.read_back(&record, 64, AtALink::Refuse), Err(not_kept.clone()));
    assert_eq!(not_kept_in(records.replace(&record, b"x", Mode::Set(0o600), AtALink::Refuse)), Some(not_kept.clone()));
    assert!(matches!(records.read_text(&record), Err(RecordError::NotKept(found)) if found == not_kept));
    assert!(matches!(records.make_folder(&places.folder), Err(RecordError::NotKept(found)) if found == not_kept));
    assert_eq!(not_kept.to_string(), NOT_KEPT);
    assert!(!places.folder.exists());
}

#[test]
fn records_ask_git_within_the_pass_they_are_given() {
    let places = RecordPlaces::new("pass", "cache");
    let pass = Pass::default();
    let records = places.records().within(&pass);
    let record = records.path(&["push-record", "a.json"]);
    fs::create_dir_all(record.parent().unwrap()).unwrap();
    assert!(matches!(records.replace(&record, b"x", Mode::Set(0o600), AtALink::Refuse), Ok(())));
    let asked: Vec<PathBuf> = pass.answers().into_keys().collect();
    assert_eq!(asked, vec![fs::canonicalize(&places.folder).unwrap(), fs::canonicalize(record.parent().unwrap()).unwrap()]);
    assert!(pass.answers().values().all(|waits| !waits) && pass.stalled().is_empty());
}

#[test]
fn a_record_that_cannot_be_written_says_why() {
    let places = RecordPlaces::new("not-written", "cache");
    let records = places.records();
    let record = records.path(&["push-record", "a.json"]);
    records.make_folder(record.parent().unwrap()).unwrap();
    let elsewhere = places.isolated.root().join("elsewhere");
    fs::write(&elsewhere, "kept").unwrap();
    symlink(&elsewhere, &record).unwrap();
    assert!(matches!(records.replace(&record, b"x", Mode::Set(0o600), AtALink::Refuse), Err(RecordError::Write(_))));
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "kept");
}
