//! Tests that a path is made absolute and resolved as Python does on this system.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::{path_of_text, path_text};
use saw_platform::sandbox::Isolated;
use saw_platform::system_paths::{absolute, existing_real_path, is_absolute};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::posix_paths::code_points;

fn is_long(path: &Path) -> bool {
    path_text(path).code_points().starts_with(&code_points("\\\\?\\"))
}

/// Drop a path's long-path prefix. Takes the path. Returns it without one.
fn as_typed(path: &Path) -> PathBuf {
    let text = path_text(path).code_points();
    let typed = if is_long(path) { text[4..].to_vec() } else { text };
    path_of_text(&SurrogateText::from_code_points(typed)).unwrap()
}

fn unread() -> Result<Vec<u32>, &'static str> {
    Err("the working folder was read")
}

#[test]
fn an_absolute_path_is_normalised_without_reading_the_working_folder() {
    let (given, wanted) = if cfg!(windows) { ("C:\\a\\..\\b/./c", "C:\\b\\c") } else { ("/a/../b/./c", "/b/c") };
    assert_eq!(absolute(&code_points(given), unread), Ok(code_points(wanted)));
}

#[test]
fn a_relative_path_is_made_absolute_from_the_working_folder() {
    let made = absolute(&code_points("a/../b"), || Ok::<_, &str>(code_points(if cfg!(windows) { "C:\\w" } else { "/w" }))).unwrap();
    assert!(is_absolute(&made) && made.ends_with(&code_points("b")), "{made:?}");
    if cfg!(unix) {
        assert_eq!(made, code_points("/w/b"));
        assert_eq!(absolute(&code_points("b"), unread), Err("the working folder was read"));
    }
}

#[test]
fn an_existing_path_resolves_to_its_real_name_and_a_missing_one_does_not() {
    let place = Isolated::new("system-paths").unwrap();
    let folder = place.root().join("real");
    fs::create_dir(&folder).unwrap();
    let resolved = existing_real_path(&as_typed(&folder).join(".").join("..").join("real")).unwrap();
    assert_eq!(resolved.file_name(), folder.file_name());
    assert_eq!(fs::canonicalize(&resolved).unwrap(), fs::canonicalize(&folder).unwrap());
    assert!(!is_long(&resolved), "{resolved:?}");
    assert_eq!(is_long(&existing_real_path(&folder).unwrap()), is_long(&folder));
    assert!(existing_real_path(&place.root().join("missing")).is_err());
}
