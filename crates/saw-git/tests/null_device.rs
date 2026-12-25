//! Tests for naming the null device, a settings file that reads empty on every system.

use std::path::Path;

use saw_git::operator_scopes::is_null_device;

#[cfg(unix)]
#[test]
fn the_unix_null_device_is_named() {
    assert!(is_null_device(Path::new("/dev/null")));
    assert!(!is_null_device(Path::new("nul")));
}

#[cfg(windows)]
#[test]
fn the_windows_null_device_is_named_in_any_case() {
    for named in ["nul", "NUL", r"\\.\nul", r"\\.\NUL"] {
        assert!(is_null_device(Path::new(named)), "{named}");
    }
    assert!(!is_null_device(Path::new(r"C:\nul.txt")));
}
