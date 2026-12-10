//! Tests that resolving and naming a Windows path keeps the drive it names.

#![cfg(windows)]

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf, Prefix};

use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::paths::{key_of, real_path};

/// Give the drive letter a path starts with. Takes the path. Returns the letter, if it names one.
fn drive_of(path: &Path) -> Option<u8> {
    match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => Some(letter.to_ascii_uppercase()),
            _ => None,
        },
        _ => None,
    }
}

/// Write a path's folders under a drive letter. Takes the path and the letter. Returns the path.
fn on_drive(path: &Path, letter: u8) -> PathBuf {
    let folders: PathBuf = path.components().skip_while(|part| matches!(part, Component::Prefix(_))).collect();
    PathBuf::from(format!("{}:", letter as char)).join(folders)
}

#[test]
fn a_resolved_path_keeps_its_drive() {
    let place = Isolated::new("drive").unwrap();
    let drive = drive_of(place.root()).expect("the sandbox lies on a drive");
    for given in [place.root().join("repo").join(".git"), on_drive(place.root(), drive).join("repo").join(".git")] {
        let resolved = real_path(&given);
        assert_eq!(drive_of(&resolved), Some(drive), "{given:?} resolved to {resolved:?}");
        assert!(resolved.ends_with(Path::new("repo").join(".git")), "{given:?} resolved to {resolved:?}");
    }
}

#[test]
fn the_same_folders_on_two_drives_get_two_names() {
    let place = Isolated::new("two-drives").unwrap();
    let drive = drive_of(place.root()).expect("the sandbox lies on a drive");
    let other = if drive == b'Z' { b'Y' } else { b'Z' };
    let here = on_drive(place.root(), drive).join(".git");
    let there = on_drive(place.root(), other).join(".git");
    assert_eq!(drive_of(&real_path(&there)), Some(other));
    assert_ne!(key_of(&real_path(&here)), key_of(&real_path(&there)));
}

#[test]
fn a_parent_part_stays_on_the_drive() {
    let place = Isolated::new("parent-part").unwrap();
    let drive = drive_of(place.root()).expect("the sandbox lies on a drive");
    let root = on_drive(place.root(), drive);
    let through_a_parent = real_path(&root.join("gone").join("..").join("repo"));
    assert_eq!(through_a_parent, real_path(&root.join("repo")));
    assert_eq!(drive_of(&through_a_parent), Some(drive));
}

#[test]
fn a_drive_relative_path_starts_at_the_current_folder_of_its_drive() {
    let _place = Isolated::new("drive-relative").unwrap();
    let here = std::env::current_dir().unwrap();
    let drive = drive_of(&here).expect("the current folder lies on a drive");
    let given = PathBuf::from(format!("{}:repo", drive as char));
    assert_eq!(real_path(&given), real_path(&here.join("repo")));
}

#[test]
fn a_rooted_path_takes_the_drive_of_the_current_folder() {
    let _place = Isolated::new("rooted").unwrap();
    let drive = drive_of(&std::env::current_dir().unwrap()).expect("the current folder lies on a drive");
    let given = Path::new("\\repo");
    assert_eq!(real_path(given), real_path(&on_drive(given, drive)));
}

#[test]
fn a_parent_part_after_a_folder_link_is_applied_to_the_path_as_written() {
    let place = Isolated::new("link-then-parent").unwrap();
    let drive = drive_of(place.root()).expect("the sandbox lies on a drive");
    let root = on_drive(place.root(), drive);
    let work = root.join("work");
    let elsewhere = root.join("elsewhere").join("deep");
    std::fs::create_dir_all(work.join("cache")).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::windows::fs::symlink_dir(&elsewhere, work.join("link")).expect("a folder link needs Developer Mode or an administrator");
    let given = work.join("link").join("..").join("cache");
    assert_eq!(real_path(&given), real_path(&work.join("cache")));
}

#[test]
fn names_differing_only_in_a_lone_surrogate_get_two_names() {
    let name = |unit: u16| OsString::from_wide(&[b'C' as u16, b':' as u16, b'\\' as u16, unit]);
    let lone = name(0xD800);
    assert_ne!(key_of(Path::new(&lone)), key_of(Path::new(&name(0xD801))));
    assert_ne!(key_of(Path::new(&lone)), key_of(Path::new(&name(0xFFFD))));
}
