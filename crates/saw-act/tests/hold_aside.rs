//! What is where a denial goes is moved aside under a free name beside it, read back, and put back
//! while its place is free.
#![cfg(unix)]

use std::fs;

use saw_act::hold_aside::{hold, move_aside, put_back};
use saw_model::host_denials::PutBack;
use saw_platform::host_denial::HostRights;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

const NOW: Now = Now { utc_microseconds: 1_797_416_430_123_456, local_offset_seconds: 0 };

#[test]
fn a_folder_is_moved_aside_under_a_free_name_and_put_back() {
    let sandbox = Isolated::new("hold-aside").unwrap();
    let place = sandbox.file("home/place/file", b"kept").unwrap().parent().unwrap().to_path_buf();
    sandbox.file("home/place.saw-held-20261216T102030Z", b"taken").unwrap();
    let rights = HostRights::of_this_process(sandbox.sandbox().env());
    let held = hold(&place).unwrap();
    let moved = move_aside(&place, &held, &NOW, &rights);
    assert_eq!(moved.held, Some(place.with_file_name("place.saw-held-20261216T102030Z-2")));
    assert!(!moved.mismatch && !place.exists());
    drop(held);
    assert_eq!(put_back(&place, &|_| Ok(true)), PutBack::KeptAside);
    assert_eq!(put_back(&place, &|_| Err(std::io::Error::other("cannot tell"))), PutBack::NotPutBack);
    assert_eq!(put_back(&place, &|_| Ok(false)), PutBack::PutBack);
    assert_eq!(fs::read(place.join("file")).unwrap(), b"kept");
    assert_eq!(put_back(&place, &|_| Ok(false)), PutBack::PathTaken);
    fs::remove_file(place.with_file_name("place.saw-held-20261216T102030Z")).unwrap();
    assert_eq!(put_back(&place, &|_| Ok(false)), PutBack::NothingHeld);
}

#[test]
fn what_changed_after_it_was_held_is_not_moved() {
    let sandbox = Isolated::new("hold-aside-changed").unwrap();
    let place = sandbox.folder("home/place").unwrap();
    let held = hold(&place).unwrap();
    fs::remove_dir(&place).unwrap();
    fs::create_dir(&place).unwrap();
    let moved = move_aside(&place, &held, &NOW, &HostRights::of_this_process(sandbox.sandbox().env()));
    assert_eq!((moved.held, moved.mismatch), (None, false));
    assert!(place.is_dir());
}
