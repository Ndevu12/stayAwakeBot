//! Removal on one device finishes at any depth, far past where main's own recursion stops.

#![cfg(unix)]

use std::collections::BTreeSet;
use std::ffi::OsStr;

use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::write::{hold, open_folder};

const LEVELS: usize = 5_000;

fn deep_tree(isolated: &Isolated, levels: usize, mounted_at: Option<usize>) -> Option<std::path::PathBuf> {
    let parent = isolated.folder("parent").expect("folder");
    let mut folder = open_folder(&parent, false, 0o777).expect("opened");
    let mut here = parent.clone();
    let mut mounted = None;
    for level in 0..levels {
        folder.make_dir(OsStr::new("d"), 0o755).expect("made");
        if level % 1000 == 0 {
            folder.make_dir(OsStr::new("side"), 0o500).expect("made");
        }
        here.push("d");
        if Some(level) == mounted_at {
            mounted = Some(here.clone());
        }
        folder = folder.open_under(std::path::Path::new("d")).expect("entered");
    }
    mounted
}

#[test]
fn five_thousand_levels_are_removed_whole() {
    let isolated = Isolated::new("deep-removal-whole").expect("sandbox");
    deep_tree(&isolated, LEVELS, None);
    let parent = isolated.root().join("parent");
    let held = hold(&parent).expect("held");
    let device = held.device().expect("device");
    assert!(held.remove_on_one_device(OsStr::new("d"), device, &BTreeSet::new(), &parent));
    assert_eq!(held.names().expect("names"), ["side"]);
}

#[test]
fn a_mount_point_deep_down_stops_only_its_own_branch() {
    let isolated = Isolated::new("deep-removal-mount").expect("sandbox");
    let mounted = deep_tree(&isolated, 2_000, Some(1_500)).expect("a mount point");
    let parent = isolated.root().join("parent");
    let held = hold(&parent).expect("held");
    let device = held.device().expect("device");
    assert!(!held.remove_on_one_device(OsStr::new("d"), device, &BTreeSet::from([mounted.clone()]), &parent));
    assert!(held.names().expect("names").iter().any(|name| name == "d"));
    let mut above = open_folder(&parent, false, 0o777).expect("opened");
    for _ in 1..mounted.components().filter(|part| part.as_os_str() == "d").count() {
        above = above.open_under(std::path::Path::new("d")).expect("entered");
    }
    assert_eq!(above.names().expect("listed"), ["d"]);
    assert!(held.remove_on_one_device(OsStr::new("d"), device, &BTreeSet::new(), &parent));
}
