#![cfg(windows)]

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use saw_platform::files::{path_of_text, path_text};
use saw_utils::encodings::surrogate_text::SurrogateText;

#[test]
fn an_unpaired_surrogate_is_held_as_python_holds_it_and_written_back() {
    let name = OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800, 0x61, 0xdc00]);
    let text = path_text(Path::new(&name));
    assert_eq!(text.code_points(), [0x43, 0x3a, 0x5c, 0xd800, 0x61, 0xdc00]);
    let written = path_of_text(&text).expect("every text names a Windows path");
    assert_eq!(written.as_os_str().encode_wide().collect::<Vec<u16>>(), [0x43, 0x3a, 0x5c, 0xd800, 0x61, 0xdc00]);
}

#[test]
fn a_character_beyond_sixteen_bits_reads_as_one_code_point() {
    let text = path_text(Path::new("C:\\x\\\u{1f600}"));
    assert_eq!(text.code_points()[5..], [0x1f600]);
    assert_eq!(text, SurrogateText::Text("C:\\x\\\u{1f600}".to_string()));
    let joined = path_of_text(&SurrogateText::CodePoints(vec![0x61, 0xd83d, 0xde00])).expect("every text names a Windows path");
    assert_eq!(path_text(&joined).code_points(), [0x61, 0x1f600]);
}
