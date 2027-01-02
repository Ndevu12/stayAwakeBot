//! Tests for the walk that follows linked folders and lists files, the pattern expansion that
//! matches hidden names, and the identity two names for one folder share.

use std::ops::ControlFlow;
use std::path::PathBuf;

use saw_platform::files::presence::canonical_id;
use saw_platform::files::{glob_under, glob_under_noting_named_unlistable, walk_tree};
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

#[cfg(unix)]
#[test]
fn a_named_folder_that_will_not_open_is_handed_back_and_a_chosen_or_missing_one_is_not() {
    use std::os::unix::fs::PermissionsExt;
    let isolated = Isolated::new("path-glob-closed").unwrap();
    let base = isolated.folder("base").unwrap();
    isolated.folder("base/Open/resources/app").unwrap();
    isolated.folder("base/Chosen/resources/app").unwrap();
    isolated.folder("base/Named/resources/app").unwrap();
    let (chosen, closed) = (base.join("Chosen"), base.join("Named/resources"));
    std::fs::set_permissions(&chosen, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let mut unlistable = Vec::new();
    let found = glob_under_noting_named_unlistable(&base, "*/resources/app", &mut unlistable);
    let deeper = glob_under_noting_named_unlistable(&base, "*/*/resources/app", &mut unlistable);
    let missing = glob_under_noting_named_unlistable(&base, "Missing/*/app", &mut unlistable);
    let plain = glob_under(&base, "*/resources/app");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&chosen, std::fs::Permissions::from_mode(0o755)).unwrap();
    if saw_platform::account::effective_user_id() == 0 {
        return;
    }
    assert_eq!((found.clone(), plain), (vec![base.join("Open/resources/app")], found));
    assert!(deeper.is_empty() && missing.is_empty());
    assert_eq!(unlistable, [closed]);
}
