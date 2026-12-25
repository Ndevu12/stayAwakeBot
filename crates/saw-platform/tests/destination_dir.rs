//! Tests for the folder chosen for what the operator asked saw to write: the named one when it takes
//! files, else a kept one and the line saying why.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use saw_platform::sandbox::Isolated;

#[test]
fn a_named_folder_that_takes_files_is_made_and_chosen() {
    let isolated = Isolated::new("destination-named").unwrap();
    let named = isolated.root().join("out").join("reports");
    let chosen = isolated.sandbox().scratch().destination_dir(&named, "security reports").unwrap();
    assert_eq!((chosen.folder.as_path(), chosen.notice), (named.as_path(), None));
    assert_eq!(fs::read_dir(&named).unwrap().count(), 0);
}

#[test]
fn a_link_at_the_write_check_is_removed_and_the_folder_chosen() {
    let isolated = Isolated::new("destination-check").unwrap();
    let named = isolated.folder("reports").unwrap();
    let elsewhere = isolated.file("elsewhere", b"kept\n").unwrap();
    symlink(&elsewhere, named.join(".saw-write-check")).unwrap();
    let chosen = isolated.sandbox().scratch().destination_dir(&named, "security reports").unwrap();
    assert_eq!(chosen.notice, None);
    assert!(fs::symlink_metadata(named.join(".saw-write-check")).is_err());
    assert_eq!(fs::read(&elsewhere).unwrap(), b"kept\n");
}

#[test]
fn a_folder_that_cannot_be_written_is_replaced_by_a_kept_one() {
    let isolated = Isolated::new("destination-shut").unwrap();
    let shut = isolated.folder("shut").unwrap();
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o500)).unwrap();
    let named = shut.join("reports");
    let chosen = isolated.sandbox().scratch().destination_dir(&named, "security reports").unwrap();
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o700)).unwrap();
    let kept = isolated.root().join("home/.local/state/saw/reports/security-reports");
    assert_eq!(chosen.folder.parent(), Some(kept.as_path()));
    let expected = format!("error: security reports directory {} cannot be written (Permission denied); saw wrote the security reports to {} instead.", named.display(), chosen.folder.display());
    assert_eq!(chosen.notice, Some(expected));
}

#[test]
fn a_folder_reached_through_an_untrusted_link_is_replaced_by_a_kept_one() {
    let isolated = Isolated::new("destination-link").unwrap();
    let real = isolated.folder("real").unwrap();
    let open = isolated.folder("open").unwrap();
    symlink(&real, open.join("link")).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let named = open.join("link");
    let chosen = isolated.sandbox().scratch().destination_dir(&named, "the full report").unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(chosen.notice.unwrap().contains(&format!("{} is reached through a link saw does not follow;", named.display())));
    assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
}
