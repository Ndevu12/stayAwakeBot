//! Tests for writing a path as `pathlib` writes it.

use std::path::PathBuf;

use saw_platform::sandbox::paths::{lost_its_root, tidy};

#[test]
fn a_path_is_written_as_pathlib_writes_it() {
    let cases = [("a/./b//c/", "a/b/c"), ("./a", "a"), (".", "."), ("", "."), ("a/../b", "a/../b"), ("/", "/"), ("///x//y", "/x/y")];
    for (given, written) in cases {
        assert_eq!(tidy(PathBuf::from(given)), PathBuf::from(written), "{given}");
    }
}

#[cfg(unix)]
#[test]
fn a_start_of_exactly_two_separators_is_kept() {
    for (given, written) in [("//x/./y/", "//x/y"), ("//", "//"), ("//x", "//x")] {
        assert_eq!(tidy(PathBuf::from(given)).as_os_str(), written, "{given}");
    }
}

#[cfg(windows)]
#[test]
fn a_windows_path_keeps_the_separator_after_its_drive() {
    let cases = [
        (r"C:\Users\user", r"C:\Users\user"),
        (r"C:/Users/./user//x", r"C:\Users\user\x"),
        (r"C:\", r"C:\"),
        (r"C:Users\user", r"C:Users\user"),
        (r"\Users\user", r"\Users\user"),
        (r"\\server\share\a\.\b", r"\\server\share\a\b"),
        (r"\\?\C:\Users\user", r"\\?\C:\Users\user"),
    ];
    for (given, written) in cases {
        assert_eq!(tidy(PathBuf::from(given)).as_os_str(), written, "{given}");
    }
}

#[cfg(windows)]
#[test]
fn only_the_same_path_without_the_separator_after_its_drive_has_lost_its_root() {
    let whole = PathBuf::from(r"C:\Users\user\.config\saw\git-template");
    assert!(lost_its_root(&PathBuf::from(r"C:Users\user\.config\saw\git-template"), &whole));
    for other in [r"C:\Users\user\.config\saw\git-template", r"C:Users\other\.config\saw\git-template", r"D:Users\user\.config\saw\git-template", r"Users\user\.config\saw\git-template"] {
        assert!(!lost_its_root(&PathBuf::from(other), &whole), "{other}");
    }
}

#[cfg(unix)]
#[test]
fn a_relative_path_has_lost_no_root_where_paths_have_no_drive() {
    assert!(!lost_its_root(&PathBuf::from("home/user/.config/saw"), &PathBuf::from("/home/user/.config/saw")));
}
