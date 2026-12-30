//! Tests that the audit names the container storage and the mounted drives its result does not cover, and says
//! nothing when there are none.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use saw_domains::host::coverage::storage::UnexaminedStorage;
use saw_domains::host::document::{as_a_sentence, scope_notes};
use saw_platform::sandbox::Isolated;

/// Make a folder that holds one file.
fn holding(folder: &Path) {
    fs::create_dir_all(folder).unwrap();
    fs::write(folder.join("a"), "a").unwrap();
}

#[test]
fn container_storage_and_mounted_drives_are_named_and_the_boot_volume_is_not() {
    let sandbox = Isolated::new("unexamined-storage").unwrap();
    let (root, home) = (sandbox.folder("root").unwrap(), sandbox.folder("home").unwrap());
    holding(&root.join("Volumes/Backup"));
    holding(&root.join("Volumes/.hidden"));
    fs::create_dir_all(root.join("Volumes/Empty")).unwrap();
    std::os::unix::fs::symlink(&root, root.join("Volumes/Macintosh HD")).unwrap();
    holding(&root.join("media/someone/USB"));
    fs::create_dir_all(root.join("mnt")).unwrap();
    holding(&home.join(".colima"));
    holding(&home.join(".local/share/containers/storage"));
    let found = UnexaminedStorage::under(&home, &root);
    assert_eq!(found.container_engines, ["Podman", "Colima"]);
    assert_eq!(found.mounted_drives, [root.join("Volumes/Backup"), root.join("media/someone/USB")]);
    let note = found.note();
    assert!(note.starts_with("This result does not cover container storage (Podman, Colima) or the mounted drives ") && note.ends_with(": scan a drive, or an image's exported files, with `saw scan <folder>`."), "{note}");
}

#[test]
fn a_drive_that_cannot_be_read_is_named() {
    let sandbox = Isolated::new("unexamined-storage-locked").unwrap();
    let (root, home) = (sandbox.folder("root").unwrap(), sandbox.folder("home").unwrap());
    let locked = root.join("Volumes/Locked");
    holding(&locked);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let found = UnexaminedStorage::under(&home, &root);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(found.mounted_drives, [locked]);
}

#[test]
fn one_kind_alone_is_worded_for_itself_and_nothing_found_says_nothing() {
    let drive = UnexaminedStorage { mounted_drives: vec!["/Volumes/Backup".into()], ..UnexaminedStorage::default() };
    assert_eq!(drive.note(), "This result does not cover the mounted drive /Volumes/Backup: scan a drive with `saw scan <folder>`.");
    let engine = UnexaminedStorage { container_engines: vec!["Docker"], ..UnexaminedStorage::default() };
    assert_eq!(engine.note(), "This result does not cover container storage (Docker): scan an image's exported files with `saw scan <folder>`.");
    let sandbox = Isolated::new("unexamined-storage-none").unwrap();
    let nothing = UnexaminedStorage::under(&sandbox.folder("home").unwrap(), &sandbox.folder("root").unwrap());
    assert_eq!((nothing.note(), nothing), (String::new(), UnexaminedStorage::default()));
}

#[test]
fn each_sentence_stands_beside_the_result_as_written() {
    let notes = scope_notes(&[], &[as_a_sentence(""), "This result does not cover the mounted drive /Volumes/Backup.".to_string()]);
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert_eq!(notes[1], "This result does not cover the mounted drive /Volumes/Backup.");
    let hostile = scope_notes(&[], &["This result does not cover the mounted drive /Volumes/a\u{1b}[2Jb.".to_string()]);
    assert_eq!(hostile[1], "This result does not cover the mounted drive /Volumes/a [2Jb.");
    assert_eq!(as_a_sentence("process arguments cannot be read"), "Process arguments cannot be read.");
}
