//! Tests for the symlinks a walk meets: in the order `os.walk` lists them, never entered.

#![cfg(unix)]

use std::os::unix::fs::symlink;
use std::path::PathBuf;

use saw_platform::files::{LinkMet, walk};
use saw_platform::sandbox::Isolated;

#[test]
fn a_walk_lists_each_link_once_linked_folders_first_and_enters_none() {
    let isolated = Isolated::new("walk-links").unwrap();
    let root = isolated.folder("tree").unwrap();
    let outside = isolated.folder("outside").unwrap();
    isolated.file("outside/inside.txt", b"x").unwrap();
    symlink(&outside, root.join("b-folder")).unwrap();
    symlink("missing", root.join("a-dangling")).unwrap();
    symlink(&outside, root.join("node_modules")).unwrap();
    isolated.folder("tree/node_modules-real").unwrap();
    let found = walk(&root, &root, &|name| name == "node_modules");
    let mut folders: Vec<&LinkMet> = found.links.iter().filter(|link| link.names_folder).collect();
    folders.sort_by_key(|link| link.path.clone());
    assert_eq!(
        folders,
        [
            &LinkMet { path: PathBuf::from("b-folder"), names_folder: true, left_out: false },
            &LinkMet { path: PathBuf::from("node_modules"), names_folder: true, left_out: true },
        ]
    );
    assert_eq!(found.links.last(), Some(&LinkMet { path: PathBuf::from("a-dangling"), names_folder: false, left_out: false }));
    assert!(found.files.iter().all(|file| !file.starts_with("b-folder")));
}
