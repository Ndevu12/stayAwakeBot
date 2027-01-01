//! Tests for the top-down folder walk: each folder before the folders under it, only the folders the
//! visitor keeps, never a linked folder, and each folder that cannot be listed reported.

use std::path::PathBuf;

use saw_platform::files::walk_folders;
use saw_platform::sandbox::Isolated;

#[test]
fn each_folder_is_visited_before_the_folders_under_it_and_only_where_the_visitor_goes() {
    let isolated = Isolated::new("walk-folders").unwrap();
    let tree = isolated.folder("tree").unwrap();
    for folder in ["a/inner", "b/deeper/deepest", "skipped/below"] {
        isolated.folder(&format!("tree/{folder}")).unwrap();
    }
    isolated.file("tree/b/file.txt", b"x").unwrap();
    let mut visited: Vec<PathBuf> = Vec::new();
    let mut unlisted = Vec::new();
    walk_folders(
        &tree,
        &mut |folder, folders, _| {
            visited.push(folder.strip_prefix(&tree).unwrap().to_path_buf());
            folders.retain(|name| name != "skipped");
        },
        &mut |folder, _| unlisted.push(folder.to_path_buf()),
    );
    assert_eq!(visited.len(), 6, "{visited:?}");
    for (above, below) in [("", "a"), ("a", "a/inner"), ("b", "b/deeper"), ("b/deeper", "b/deeper/deepest")] {
        let at = |folder: &str| visited.iter().position(|seen| seen == &PathBuf::from(folder)).unwrap();
        assert!(at(above) < at(below), "{visited:?}");
    }
    assert!(!visited.contains(&PathBuf::from("skipped")) && unlisted.is_empty());
}

#[cfg(unix)]
#[test]
fn a_linked_folder_is_listed_and_not_entered_and_an_unlistable_folder_is_reported() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let isolated = Isolated::new("walk-folders-links").unwrap();
    let tree = isolated.folder("tree").unwrap();
    isolated.folder("tree/real/inside").unwrap();
    std::os::unix::fs::symlink(tree.join("real"), tree.join("linked")).unwrap();
    let locked = isolated.folder("tree/locked").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let listable_anyway = fs::read_dir(&locked).is_ok();
    let (mut visited, mut named, mut unlisted) = (Vec::new(), Vec::new(), Vec::new());
    walk_folders(
        &tree,
        &mut |folder, folders, _| {
            visited.push(folder.to_path_buf());
            named.extend(folders.iter().cloned());
        },
        &mut |folder, _| unlisted.push(folder.to_path_buf()),
    );
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(named.iter().any(|name| name == "linked"));
    assert!(!visited.contains(&tree.join("linked")) && visited.contains(&tree.join("real/inside")));
    if !listable_anyway {
        assert_eq!(unlisted, [locked]);
    }
}

#[test]
fn a_start_that_is_no_folder_is_reported_unlisted() {
    let isolated = Isolated::new("walk-folders-file").unwrap();
    let file = isolated.file("only.txt", b"x").unwrap();
    let mut unlisted = Vec::new();
    walk_folders(&file, &mut |_, _, _| panic!("a file is not visited"), &mut |folder, _| unlisted.push(folder.to_path_buf()));
    assert_eq!(unlisted, [file]);
}
