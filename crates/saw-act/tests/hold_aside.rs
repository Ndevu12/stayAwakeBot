//! What is where a denial goes is moved aside under a free name beside it, recorded and read back,
//! and only what the record names is put back.
#![cfg(unix)]

use std::fs;

use saw_act::hold_aside::{hold, move_aside, put_back};
use saw_model::host_denials::PutBack;
use saw_platform::host_denial::HostRights;
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::stores::Stores;
use saw_utils::local_time::Now;

const NOW: Now = Now { utc_microseconds: 1_797_416_430_123_456, local_offset_seconds: 0 };

#[test]
fn a_folder_is_moved_aside_under_a_free_name_and_put_back() {
    let sandbox = Isolated::new("hold-aside").unwrap();
    let place = sandbox.file("home/place/file", b"kept").unwrap().parent().unwrap().to_path_buf();
    sandbox.file("home/place.saw-held-20261216T102030Z", b"taken").unwrap();
    let record = Stores::new(sandbox.sandbox().env()).held_aside();
    let rights = HostRights::of_this_process(sandbox.sandbox().env());
    let held = hold(&place).unwrap();
    let moved = move_aside(&place, &held, &NOW, &rights, &record);
    assert_eq!(moved.held, Some(place.with_file_name("place.saw-held-20261216T102030Z-2")));
    assert!(!moved.mismatch && moved.not_recorded.is_none() && !place.exists());
    drop(held);
    assert_eq!(put_back(&place, &|_| Ok(true), &record), PutBack::KeptAside);
    assert_eq!(put_back(&place, &|_| Err(std::io::Error::other("cannot tell")), &record), PutBack::NotPutBack);
    assert_eq!(put_back(&place, &|_| Ok(false), &record), PutBack::PutBack);
    assert_eq!(fs::read(place.join("file")).unwrap(), b"kept");
    assert_eq!(fs::read_to_string(&record).unwrap(), "{\"version\": 1, \"entries\": []}");
}

#[test]
fn an_entry_beside_it_saw_did_not_move_is_left_alone() {
    let sandbox = Isolated::new("hold-aside-foreign").unwrap();
    let place = sandbox.root().join("home/place");
    let foreign = sandbox.folder("home/place.saw-held-20261216T102030Z").unwrap();
    let record = Stores::new(sandbox.sandbox().env()).held_aside();
    assert_eq!(put_back(&place, &|_| Ok(false), &record), PutBack::NotPutBack);
    assert!(foreign.is_dir() && !place.exists());
    fs::remove_dir(&foreign).unwrap();
    assert_eq!(put_back(&place, &|_| Ok(false), &record), PutBack::NothingHeld);
}

#[test]
fn nothing_is_moved_when_its_record_cannot_be_written() {
    let sandbox = Isolated::new("hold-aside-unrecorded").unwrap();
    let place = sandbox.folder("home/place").unwrap();
    let record = sandbox.file("home/a-file", b"x").unwrap().join("held-aside.json");
    let held = hold(&place).unwrap();
    let moved = move_aside(&place, &held, &NOW, &HostRights::of_this_process(sandbox.sandbox().env()), &record);
    assert_eq!((moved.held, moved.mismatch), (None, false));
    assert!(moved.not_recorded.is_some() && place.is_dir());
}

#[test]
fn what_changed_after_it_was_held_is_not_moved() {
    let sandbox = Isolated::new("hold-aside-changed").unwrap();
    let place = sandbox.folder("home/place").unwrap();
    let held = hold(&place).unwrap();
    fs::remove_dir(&place).unwrap();
    fs::create_dir(&place).unwrap();
    let record = Stores::new(sandbox.sandbox().env()).held_aside();
    let moved = move_aside(&place, &held, &NOW, &HostRights::of_this_process(sandbox.sandbox().env()), &record);
    assert_eq!((moved.held, moved.mismatch), (None, false));
    assert!(place.is_dir());
}
