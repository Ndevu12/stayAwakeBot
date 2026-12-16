//! On Windows, a held folder answers for itself, is settled and deleted where it was renamed to,
//! removes what is under it on one volume deleting a junction itself, refuses a junction on the way
//! or at its name, and an entry is handed to an account and read back, as main's Windows folders do.

#![cfg(windows)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::Path;
use std::time::Duration;

use saw_platform::host_denial::Holder;
use saw_platform::programs::{Runner, SystemRunner};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::write::{AtALink, Mode, WriteError, give_to, give_to_root, hold, hold_entry, owner_of, reachable_by, replace};
use saw_platform::windows_security::{ADMINISTRATORS, administrator};

fn junction(link: &Path, target: &Path) {
    let shell = format!("{}\\System32\\cmd.exe", saw_platform::system_programs::windows_system_root());
    let argv = [shell.as_str(), "/c", "mklink", "/J"].map(String::from).into_iter().chain([link.display().to_string(), target.display().to_string()]).collect::<Vec<_>>();
    let made = SystemRunner { timeout: Duration::from_secs(20) }.run(&argv, None).expect("mklink ran");
    assert_eq!(made, Some(0), "the junction was made");
}

#[test]
fn a_held_folder_is_its_own_and_is_settled_and_deleted_where_it_was_renamed_to() {
    let isolated = Isolated::new("held-windows-self").expect("sandbox");
    let folder = isolated.folder("kit").expect("folder");
    isolated.file("kit/a", b"a").expect("file");
    let mut held = hold(&folder).expect("held");
    let owner = held.owned_by(isolated.sandbox().env()).expect("owner");
    assert!(owner == Holder::Operator || (administrator() && owner == Holder::Root), "{owner:?}");
    assert!(held.device().expect("volume") != 0);
    assert_eq!(held.names().expect("names"), ["a"]);
    assert_eq!(held.names().expect("names again"), ["a"]);
    assert_eq!(held.read_regular_entry(OsStr::new("a"), 10).expect("read"), Some(b"a".to_vec()));
    assert!(held.read_regular_entry(OsStr::new("missing"), 10).is_err());
    assert!(held.read_regular_entry(OsStr::new("..\\a"), 10).is_err());
    let moved = isolated.root().join("moved");
    std::fs::rename(&folder, &moved).expect("renamed while not yet settled");
    assert!(held.is_at(&moved) && !held.is_at(&folder));
    assert!(held.remove_at(&moved).is_err(), "deleted only once settled");
    assert!(held.settle_at(&moved));
    assert!(std::fs::rename(&moved, isolated.root().join("elsewhere")).is_err(), "no one else moves it once settled");
    assert!(held.remove_on_one_device(OsStr::new("a"), held.device().expect("volume"), &BTreeSet::new(), &moved));
    held.remove_at(&moved).expect("deleted");
    assert!(!moved.exists());
}

#[test]
fn a_kit_is_removed_on_one_volume_and_a_junction_inside_is_deleted_itself() {
    let isolated = Isolated::new("held-windows-remove").expect("sandbox");
    let parent = isolated.folder("home").expect("folder");
    isolated.file("home/kit/deep/inner/file", b"x").expect("file");
    let read_only = isolated.file("home/kit/read-only", b"x").expect("file");
    let mut permissions = std::fs::metadata(&read_only).expect("found").permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&read_only, permissions).expect("marked read-only");
    let outside = isolated.folder("outside").expect("folder");
    isolated.file("outside/kept", b"kept").expect("file");
    junction(&parent.join("kit").join("deep").join("to-outside"), &outside);
    let held = hold(&parent).expect("held");
    assert!(held.remove_on_one_device(OsStr::new("kit"), held.device().expect("volume"), &BTreeSet::new(), &parent));
    assert!(!parent.join("kit").exists());
    assert_eq!(std::fs::read(outside.join("kept")).expect("kept"), b"kept");
}

#[test]
fn a_folder_on_another_volume_is_left_alone() {
    let isolated = Isolated::new("held-windows-volume").expect("sandbox");
    let parent = isolated.folder("home").expect("folder");
    isolated.file("home/kit/file", b"x").expect("file");
    let held = hold(&parent).expect("held");
    assert!(!held.remove_on_one_device(OsStr::new("kit"), held.device().expect("volume").wrapping_add(1), &BTreeSet::new(), &parent));
    assert!(parent.join("kit").join("file").exists());
}

#[test]
fn nothing_reached_through_a_junction_or_named_by_one_is_held() {
    let isolated = Isolated::new("held-windows-junction").expect("sandbox");
    let real = isolated.folder("real").expect("folder");
    isolated.folder("real/kit").expect("folder");
    let file = isolated.file("file", b"x").expect("file");
    let passage = isolated.root().join("passage");
    junction(&passage, &real);
    assert!(hold(&passage).is_err());
    assert!(hold(&passage.join("kit")).is_err());
    assert!(hold(&file).is_err());
    assert!(hold_entry(&passage, true).is_err());
    assert!(hold_entry(&passage.join("kit"), true).is_err());
    assert!(hold_entry(&file, true).is_err());
    assert!(hold_entry(&file, false).is_ok());
    assert!(hold_entry(&real, true).is_ok());
}

#[test]
fn a_junction_at_a_files_name_is_refused_even_when_trusted_links_are_followed() {
    let isolated = Isolated::new("held-windows-write").expect("sandbox");
    let elsewhere = isolated.folder("elsewhere").expect("folder");
    let record = isolated.root().join("record.json");
    junction(&record, &elsewhere);
    for at_a_link in [AtALink::Refuse, AtALink::FollowTrusted] {
        assert!(matches!(replace(&record, b"{}", Mode::AsAPlainWrite, at_a_link), Err(WriteError::Redirected(_))), "{at_a_link:?}");
    }
    assert_eq!(std::fs::read_dir(&elsewhere).expect("listed").count(), 0);
}

#[test]
fn an_entry_is_reachable_by_its_owner_and_handed_to_an_administrator_and_back() {
    let isolated = Isolated::new("held-windows-owner").expect("sandbox");
    let folder = isolated.folder("kit").expect("folder");
    let owner = owner_of(&folder).expect("owner");
    assert!(reachable_by(&folder, &owner));
    assert!(!reachable_by(&folder, &"S-1-5-21-1-2-3-1001".to_string()));
    assert!(give_to(&folder, &String::new()).is_err());
    give_to(&folder, &owner).expect("already that account's");
    if !administrator() {
        return;
    }
    give_to_root(&folder).expect("given to administrators");
    assert!(owner_of(&folder).expect("owner").eq_ignore_ascii_case(ADMINISTRATORS));
    give_to(&folder, &owner).expect("given back");
    assert!(owner_of(&folder).expect("owner").eq_ignore_ascii_case(&owner));
}
