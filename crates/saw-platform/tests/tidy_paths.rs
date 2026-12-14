//! Tests for writing a path as `pathlib` writes it.

use std::path::PathBuf;

use saw_platform::sandbox::paths::tidy;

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
