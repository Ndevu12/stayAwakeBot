//! Tests for the path helpers every crate shares: links, presence, bytes to paths, last names, one
//! file under two names, and paths from a root.

use std::path::{Path, PathBuf};

use saw_platform::files::presence::{anything_at, is_link};
use saw_platform::files::{file_name_lossy, path_of_bytes, path_of_bytes_lossy, relative_or_whole, same_file};
use saw_platform::sandbox::Isolated;
use saw_platform::search_paths::search_folders;

#[test]
fn presence_counts_a_broken_link_and_nothing_where_nothing_is() {
    let isolated = Isolated::new("shared-presence").unwrap();
    let file = isolated.file("here.txt", b"x").unwrap();
    assert!(anything_at(&file) && !is_link(&file));
    assert!(!anything_at(&isolated.path("missing").unwrap()));
    #[cfg(unix)]
    {
        let dangling = isolated.path("dangling").unwrap();
        std::os::unix::fs::symlink("missing", &dangling).unwrap();
        assert!(anything_at(&dangling) && is_link(&dangling));
    }
}

#[test]
fn one_file_is_the_same_under_two_names_and_a_missing_one_is_not() {
    let isolated = Isolated::new("shared-same-file").unwrap();
    let file = isolated.file("one.txt", b"x").unwrap();
    let other = isolated.file("two.txt", b"x").unwrap();
    assert!(same_file(&file, &isolated.root().join(".").join("one.txt")));
    assert!(!same_file(&file, &other));
    assert!(!same_file(&file, &isolated.path("missing").unwrap()));
}

#[test]
fn bytes_name_a_path_and_a_last_name_reads_as_text() {
    assert_eq!(path_of_bytes(b"a/b.txt"), Some(PathBuf::from("a/b.txt")));
    assert_eq!(path_of_bytes_lossy(b"a/b.txt"), PathBuf::from("a/b.txt"));
    #[cfg(unix)]
    assert_eq!(file_name_lossy(&path_of_bytes_lossy(b"a/b\xff")), "b\u{fffd}");
    assert_eq!(file_name_lossy(Path::new("/")), "");
}

#[test]
fn a_path_reads_from_its_root_or_whole_outside_it() {
    assert_eq!(relative_or_whole(Path::new("/r"), Path::new("/r/a/b")), PathBuf::from("a/b"));
    assert_eq!(relative_or_whole(Path::new("/r"), Path::new("/s/a")), PathBuf::from("/s/a"));
}

#[test]
fn a_quoted_entry_of_a_windows_path_names_its_folder() {
    let folders = search_folders("\"C:\\Program Files\\Git\\cmd\";here;;C:\\tools".as_ref(), true);
    assert_eq!(folders, [Path::new("C:\\Program Files\\Git\\cmd"), Path::new("C:\\tools")]);
    assert_eq!(search_folders("/a:here::/b".as_ref(), false), [Path::new("/a"), Path::new("/b")]);
}
