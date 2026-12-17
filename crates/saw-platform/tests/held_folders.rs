//! A held folder answers for itself, removes what is under it on one device only, and an entry's
//! owner and mode change only on the entry itself.

#![cfg(unix)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

use saw_platform::host_denial::Holder;
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::write::{FdinfoSource, MountIdReaders, close_to_writes, give_to, hold, hold_entry, open_to_its_owner, owner_of, reachable_by};

#[test]
fn a_held_folder_is_its_own_and_knows_where_it_is() {
    let isolated = Isolated::new("held-folder-self").expect("sandbox");
    let folder = isolated.folder("kit").expect("folder");
    isolated.file("kit/a", b"a").expect("file");
    let mut held = hold(&folder).expect("held");
    assert_eq!(held.owned_by(isolated.sandbox().env()).expect("owner"), Holder::Operator);
    assert_eq!(held.device().expect("device"), std::fs::metadata(&folder).expect("found").dev());
    assert_eq!(held.names().expect("names"), ["a"]);
    assert_eq!(held.read_regular_entry(OsStr::new("a"), 10).expect("read"), Some(b"a".to_vec()));
    assert!(held.read_regular_entry(OsStr::new("missing"), 10).is_err());
    let moved = isolated.root().join("moved");
    std::fs::rename(&folder, &moved).expect("renamed");
    assert!(held.is_at(&moved) && held.settle_at(&moved) && !held.is_at(&folder));
}

#[test]
fn a_held_folder_lists_every_entry_each_time_it_is_asked() {
    let isolated = Isolated::new("held-folder-names-twice").expect("sandbox");
    let folder = isolated.folder("kit").expect("folder");
    for name in ["a", "b", "c", "d", "e"] {
        isolated.file(&format!("kit/{name}"), b"x").expect("file");
    }
    let held = hold(&folder).expect("held");
    let mut first = held.names().expect("names");
    let mut second = held.names().expect("names");
    first.sort();
    second.sort();
    assert_eq!(first, ["a", "b", "c", "d", "e"]);
    assert_eq!(second, first);
}

#[test]
fn a_link_is_never_held_in_place_of_what_it_points_to() {
    let isolated = Isolated::new("held-folder-link").expect("sandbox");
    let folder = isolated.folder("real").expect("folder");
    let file = isolated.file("file", b"x").expect("file");
    let link = isolated.root().join("link");
    symlink(&folder, &link).expect("link");
    assert!(hold(&link).is_err());
    assert!(hold(&file).is_err());
    assert!(hold_entry(&link, true).is_err());
    assert!(hold_entry(&file, false).is_ok());
    assert!(hold_entry(&folder, true).is_ok());
}

#[test]
fn removal_takes_everything_on_the_device_and_never_follows_a_link() {
    let isolated = Isolated::new("held-folder-remove").expect("sandbox");
    let outside = isolated.file("outside/kept", b"kept").expect("file");
    isolated.file("parent/kit/deep/inner/file", b"x").expect("file");
    symlink(outside.parent().expect("folder"), isolated.root().join("parent/kit/deep/to-outside")).expect("link");
    std::fs::set_permissions(isolated.root().join("parent/kit/deep/inner"), PermissionsExt::from_mode(0o500)).expect("mode");
    let parent = isolated.root().join("parent");
    let held = hold(&parent).expect("held");
    let device = held.device().expect("device");
    assert!(held.remove_on_one_device(OsStr::new("kit"), device, &BTreeSet::new(), &parent));
    assert!(!parent.join("kit").exists() && outside.exists());
    assert!(held.remove_on_one_device(OsStr::new("kit"), device, &BTreeSet::new(), &parent));
}

#[test]
fn removal_stops_at_a_mount_point_or_another_device() {
    let isolated = Isolated::new("held-folder-mounts").expect("sandbox");
    isolated.file("parent/kit/mounted/file", b"x").expect("file");
    isolated.file("parent/kit/loose", b"x").expect("file");
    let parent = isolated.root().join("parent");
    let held = hold(&parent).expect("held");
    let device = held.device().expect("device");
    let mounts = BTreeSet::from([parent.join("kit/mounted")]);
    assert!(!held.remove_on_one_device(OsStr::new("kit"), device, &mounts, &parent));
    assert!(parent.join("kit/mounted/file").exists() && !parent.join("kit/loose").exists());
    assert!(!held.remove_on_one_device(OsStr::new("kit"), device + 1, &BTreeSet::new(), &parent));
    assert!(parent.join("kit/mounted/file").exists());
}

#[test]
fn modes_and_owners_change_on_the_entry_and_never_through_a_link() {
    let isolated = Isolated::new("held-folder-modes").expect("sandbox");
    let folder = isolated.folder("folder").expect("folder");
    let link = isolated.root().join("link");
    symlink(&folder, &link).expect("link");
    let me = owner_of(&folder).expect("owner");
    close_to_writes(&folder).expect("closed");
    assert_eq!(std::fs::metadata(&folder).expect("found").mode() & 0o7777, 0o555);
    assert!(!reachable_by(&folder, &me));
    open_to_its_owner(&folder).expect("opened");
    assert!(reachable_by(&folder, &me) && !reachable_by(&folder, &(me + 1)));
    #[cfg(target_os = "linux")]
    assert!(close_to_writes(&link).is_err());
    assert_eq!(std::fs::metadata(&folder).expect("found").mode() & 0o7777, 0o700);
    give_to(&folder, &me).expect("given back");
    assert_eq!(owner_of(&link).expect("owner"), me);
}

#[test]
fn a_removal_is_refused_where_no_reader_names_the_folder_s_mount() {
    let isolated = Isolated::new("held-folder-mount-readers").expect("sandbox");
    isolated.file("parent/kit/inner/file", b"x").expect("file");
    let parent = isolated.root().join("parent");
    let held = hold(&parent).expect("held");
    let device = held.device().expect("device");
    let none = MountIdReaders { statx: false, fdinfo: FdinfoSource::Off };
    let removed = held.remove_on_one_device_with(OsStr::new("kit"), device, &BTreeSet::new(), &parent, none);
    assert_eq!(removed, !cfg!(target_os = "linux"));
    assert_eq!(parent.join("kit/inner/file").exists(), cfg!(target_os = "linux"));
    let fdinfo_only = MountIdReaders { statx: false, fdinfo: FdinfoSource::System };
    if cfg!(target_os = "linux") {
        assert!(held.remove_on_one_device_with(OsStr::new("kit"), device, &BTreeSet::new(), &parent, fdinfo_only));
        assert!(!parent.join("kit").exists());
    }
}

#[test]
fn an_fdinfo_entry_off_proc_names_no_mount_and_the_removal_is_refused() {
    let isolated = Isolated::new("held-folder-crafted-fdinfo").expect("sandbox");
    isolated.file("parent/kit/inner/file", b"x").expect("file");
    for fd in 0..1024 {
        isolated.file(&format!("crafted/{fd}"), b"pos:\t0\nflags:\t0\nmnt_id:\t4242\n").expect("entry");
    }
    let parent = isolated.root().join("parent");
    let held = hold(&parent).expect("held");
    let device = held.device().expect("device");
    let crafted = isolated.root().join("crafted");
    let readers = MountIdReaders { statx: false, fdinfo: FdinfoSource::Folder(&crafted) };
    let removed = held.remove_on_one_device_with(OsStr::new("kit"), device, &BTreeSet::new(), &parent, readers);
    assert_eq!(removed, !cfg!(target_os = "linux"));
    assert_eq!(parent.join("kit/inner/file").exists(), cfg!(target_os = "linux"));
}
