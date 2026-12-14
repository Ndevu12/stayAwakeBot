//! Tests for the walk that follows linked folders and lists files, the pattern expansion that
//! matches hidden names, and the identity two names for one folder share.

use std::ops::ControlFlow;
use std::path::PathBuf;

use saw_platform::files::presence::canonical_id;
use saw_platform::files::{glob_under, walk_tree};
use saw_platform::sandbox::Isolated;

#[cfg(unix)]
#[test]
fn the_walk_enters_a_linked_folder_lists_files_and_stops_when_told() {
    let isolated = Isolated::new("walk-tree").unwrap();
    let tree = isolated.folder("tree").unwrap();
    isolated.file("tree/a/one.js", b"").unwrap();
    isolated.file("outside/two.js", b"").unwrap();
    std::os::unix::fs::symlink(isolated.root().join("outside"), tree.join("linked")).unwrap();
    let mut files: Vec<PathBuf> = Vec::new();
    walk_tree(&tree, &mut |folder, _, others| {
        files.extend(others.iter().map(|name| folder.strip_prefix(&tree).unwrap().join(name)));
        ControlFlow::Continue(())
    }, &mut |_, _| panic!("every folder lists"));
    files.sort();
    assert_eq!(files, [PathBuf::from("a/one.js"), PathBuf::from("linked/two.js")]);
    let mut visited = 0;
    walk_tree(&tree, &mut |_, _, _| {
        visited += 1;
        ControlFlow::Break(())
    }, &mut |_, _| {});
    assert_eq!(visited, 1);
}

#[cfg(unix)]
#[test]
fn a_pattern_matches_hidden_names_and_one_identity_names_a_linked_folder() {
    let isolated = Isolated::new("path-glob").unwrap();
    let base = isolated.folder("base").unwrap();
    for folder in [".hidden/resources/app", "Shown/resources/app", "Shown/resources/other"] {
        isolated.folder(&format!("base/{folder}")).unwrap();
    }
    isolated.file("base/plain/resources", b"a file, not a folder").unwrap();
    let mut found = glob_under(&base, "*/resources/app");
    found.sort();
    assert_eq!(found, [base.join(".hidden/resources/app"), base.join("Shown/resources/app")]);
    assert_eq!(glob_under(&base, "Shown/resources/app"), [base.join("Shown/resources/app")]);
    assert!(glob_under(&isolated.root().join("missing"), "*/x").is_empty());
    std::os::unix::fs::symlink(base.join("Shown"), base.join("Alias")).unwrap();
    assert_eq!(canonical_id(&base.join("Alias")), canonical_id(&base.join("Shown")));
    assert_ne!(canonical_id(&base.join("Alias")), canonical_id(&base.join(".hidden")));
}
