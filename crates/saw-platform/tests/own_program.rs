#![cfg(unix)]
//! A running program is told that its file was replaced only once another finished program stands in its place.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use saw_platform::programs::own_program::OwnProgram;
use saw_platform::sandbox::Isolated;

/// Held by each test: a program one test starts could hold open the file another test writes.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn alone() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(|earlier| earlier.into_inner())
}

/// Give a program that names a version, and fails when it is asked anything else.
fn saw(version: &str) -> String {
    format!("#!/bin/sh\n[ \"$1\" = --version ] && echo 'saw {version}' && exit\nexit 9\n")
}

/// Put a program at a place the way an upgrade does: written beside it, then moved over it.
fn upgraded(place: &Path, content: &str) {
    let new = place.with_extension("new");
    fs::write(&new, content).unwrap();
    fs::set_permissions(&new, fs::Permissions::from_mode(0o755)).unwrap();
    fs::rename(&new, place).unwrap();
}

/// Make a sandbox with a program, and note it like the one that runs, its file held open like a running program holds its own.
fn running(name: &str) -> (Isolated, fs::File, PathBuf, OwnProgram) {
    let sandbox = Isolated::new(name).unwrap();
    let place = sandbox.folder("bin").unwrap().join("saw");
    upgraded(&place, &saw("1"));
    let own = OwnProgram::at(vec![place.clone()], Vec::new());
    (sandbox, fs::File::open(&place).unwrap(), place, own)
}

#[test]
fn a_new_file_in_its_place_is_told_at_the_second_look() {
    let _alone = alone();
    let (_sandbox, _held, place, mut own) = running("own-program-replaced");
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, false]);
    upgraded(&place, &saw("2"));
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, true]);
}

#[test]
fn a_file_still_being_written_is_not_told() {
    let _alone = alone();
    let (_sandbox, _held, place, mut own) = running("own-program-half-written");
    upgraded(&place, &saw("2"));
    for more in 1..4 {
        assert!(!own.was_replaced());
        fs::write(&place, saw("2") + &"#\n".repeat(more)).unwrap();
    }
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, true]);
}

#[test]
fn a_file_that_is_gone_or_no_program_is_not_told() {
    let _alone = alone();
    let (_sandbox, _held, place, mut own) = running("own-program-gone");
    fs::remove_file(&place).unwrap();
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, false]);
    fs::write(&place, "no program").unwrap();
    fs::set_permissions(&place, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, false]);
    fs::remove_file(&place).unwrap();
    fs::create_dir(&place).unwrap();
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, false]);
}

#[test]
fn a_name_that_leads_to_a_later_version_is_followed_whether_the_earlier_one_is_kept_or_not() {
    let _alone = alone();
    let sandbox = Isolated::new("own-program-in-a-versioned-folder").unwrap();
    let (first, second) = (sandbox.folder("1.0").unwrap().join("saw"), sandbox.folder("1.1").unwrap().join("saw"));
    let name = sandbox.folder("bin").unwrap().join("saw");
    upgraded(&first, &saw("1"));
    std::os::unix::fs::symlink(&first, &name).unwrap();
    let mut own = OwnProgram::at(vec![first.clone(), name.clone()], Vec::new());
    let _held = fs::File::open(&first).unwrap();
    upgraded(&second, &saw("2"));
    fs::remove_file(&name).unwrap();
    std::os::unix::fs::symlink(&second, &name).unwrap();
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, true]);
    fs::remove_file(&first).unwrap();
    assert!(own.was_replaced());
}

#[test]
fn a_launcher_that_started_this_program_is_not_one_of_its_names() {
    let _alone = alone();
    let sandbox = Isolated::new("own-program-behind-a-launcher").unwrap();
    let (program, launcher) = (sandbox.folder("unpacked").unwrap().join("saw"), sandbox.folder("bin").unwrap().join("saw"));
    upgraded(&program, &saw("1"));
    upgraded(&launcher, &saw("1"));
    let mut own = OwnProgram::at(vec![program.clone(), launcher.clone()], Vec::new());
    let _held = fs::File::open(&program).unwrap();
    fs::remove_file(&program).unwrap();
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, false]);
    upgraded(&launcher, &saw("2"));
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, false]);
}

#[test]
fn a_new_file_that_does_not_name_a_version_of_saw_is_left_alone_and_a_later_one_is_told() {
    let _alone = alone();
    let (_sandbox, _held, place, mut own) = running("own-program-does-not-start");
    for other in ["\u{0}\u{1} no program of this system", "#!/bin/sh\necho 'saw 2'\nexit 3\n", "#!/bin/sh\necho 'ld.so 2'\n"] {
        upgraded(&place, other);
        assert_eq!([own.was_replaced(), own.was_replaced(), own.was_replaced()], [false; 3], "{other}");
    }
    upgraded(&place, &saw("3"));
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, true]);
}

#[test]
fn a_file_put_there_after_the_trial_is_not_started_before_it_is_tried_itself() {
    let _alone = alone();
    let (_sandbox, _held, place, mut own) = running("own-program-replaced-again");
    upgraded(&place, &saw("2"));
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, true]);
    let _tried = fs::File::open(&place).unwrap();
    upgraded(&place, &saw("3"));
    own.go_on_with_the_new_one();
    assert_eq!([own.was_replaced(), own.was_replaced()], [false, true]);
}

#[test]
#[cfg(target_os = "linux")]
fn a_new_file_an_installer_still_holds_open_is_told_again() {
    let _alone = alone();
    let (_sandbox, _held, place, mut own) = running("own-program-held-open");
    upgraded(&place, &saw("2"));
    let held_open = fs::OpenOptions::new().append(true).open(&place).unwrap();
    assert_eq!([own.was_replaced(), own.was_replaced(), own.was_replaced()], [false; 3]);
    drop(held_open);
    assert!(own.was_replaced());
}
