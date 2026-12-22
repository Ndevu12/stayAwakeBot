//! Tests for the places saw may write or delete at under a root.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::symlink;

use saw_platform::files::{is_reached_directly, is_safe_write_target};
use saw_platform::sandbox::Isolated;

#[test]
fn a_path_reached_through_a_link_is_refused_wherever_the_link_leads() {
    let isolated = Isolated::new("write-target").unwrap();
    let (root, outside) = (isolated.folder("root").unwrap(), isolated.folder("outside").unwrap());
    fs::create_dir_all(root.join("real/inner")).unwrap();
    symlink("real", root.join("within")).unwrap();
    symlink(&outside, root.join("out")).unwrap();
    for (path, safe) in [("real/inner", true), ("real/new.txt", true), ("within", false), ("within/inner", false), ("out/new.txt", false), ("../outside/new.txt", false)] {
        assert_eq!(is_safe_write_target(&root.join(path), &root), safe, "{path}");
    }
    assert!(is_reached_directly(&root.join("within"), &root));
    assert!(!is_reached_directly(&root.join("within/inner"), &root));
}

#[test]
fn a_root_reached_through_a_link_is_the_operators_own_and_is_accepted() {
    let isolated = Isolated::new("write-target-root").unwrap();
    let real = isolated.folder("real").unwrap();
    let root = isolated.root().join("named");
    symlink(&real, &root).unwrap();
    assert!(is_safe_write_target(&root.join("file.txt"), &root));
    assert!(is_safe_write_target(&fs::canonicalize(&real).unwrap().join("file.txt"), &root));
}
