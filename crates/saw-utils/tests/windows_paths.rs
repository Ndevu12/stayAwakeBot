//! Windows paths are read by Python's `ntpath` rules on any system.

use saw_utils::windows_paths::{is_absolute, normalised, split_root};

fn parts(drive: &str, root: &str, rest: &str) -> (String, String, String) {
    (drive.into(), root.into(), rest.into())
}

#[test]
fn a_path_is_absolute_with_a_drive_and_root_or_a_double_separator() {
    assert!(is_absolute("C:\\x") && is_absolute("c:/x") && is_absolute("\\\\server\\share") && is_absolute("//x"));
    assert!(!is_absolute("C:x") && !is_absolute("\\x") && !is_absolute("x") && !is_absolute(""));
}

#[test]
fn the_drive_root_and_rest_split_as_ntpath_splits_them() {
    assert_eq!(split_root("C:\\Windows"), parts("C:", "\\", "Windows"));
    assert_eq!(split_root("C:Windows"), parts("C:", "", "Windows"));
    assert_eq!(split_root("//server/share/x"), parts("//server/share", "/", "x"));
    assert_eq!(split_root("\\\\?\\UNC\\server\\share\\x"), parts("\\\\?\\UNC\\server\\share", "\\", "x"));
    assert_eq!(split_root("\\\\server"), parts("\\\\server", "", ""));
    assert_eq!(split_root("\\Windows"), parts("", "\\", "Windows"));
}

#[test]
fn a_path_normalises_as_ntpath_normalises_it() {
    assert_eq!(normalised("C:/a//b/./c/../d/"), "C:\\a\\b\\d");
    assert_eq!(normalised("C:\\..\\x"), "C:\\x");
    assert_eq!(normalised("..\\..\\x"), "..\\..\\x");
    assert_eq!(normalised(""), ".");
    assert_eq!(normalised("C:"), "C:");
    assert_eq!(normalised("\\\\server\\share\\"), "\\\\server\\share\\");
}
