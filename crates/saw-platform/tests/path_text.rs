#![cfg(unix)]

use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use saw_platform::files::{path_of_text, path_text};
use saw_utils::encodings::surrogate_text::SurrogateText;

#[test]
fn a_name_that_is_not_utf8_is_held_as_python_holds_it_and_written_back() {
    let path = Path::new(std::ffi::OsStr::from_bytes(b"/opt/x/b\xffd"));
    let text = path_text(path);
    assert_eq!(text.code_points()[7..], [0x62, 0xdcff, 0x64]);
    assert_eq!(path_of_text(&text).as_deref(), Some(path));
    assert_eq!(path_of_text(&SurrogateText::CodePoints(vec![0x2f, 0xd800])), None);
}

#[test]
fn a_path_that_is_not_utf8_is_joined_and_normalised_byte_for_byte() {
    use saw_platform::files::exact_paths::{joined, normalised, starts_at_root};
    let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
    let folder = Path::new(std::ffi::OsStr::from_bytes(b"/opt/r\xff/"));
    assert_eq!(bytes(&joined(folder, Path::new("e.cfg"))), b"/opt/r\xff/e.cfg");
    assert_eq!(bytes(&joined(folder, Path::new("/abs"))), b"/abs");
    let messy = Path::new(std::ffi::OsStr::from_bytes(b"//opt/./r\xff/x/../h\xff/"));
    assert_eq!(bytes(&normalised(messy)), b"//opt/r\xff/h\xff");
    assert_eq!(bytes(&normalised(Path::new(""))), b".");
    assert!(starts_at_root(folder) && !starts_at_root(Path::new("r/x")));
}
