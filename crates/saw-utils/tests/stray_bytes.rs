//! Tests text read from bytes that are UTF-8 but for some stray Latin-1.

use saw_utils::encodings::stray_bytes::with_stray_bytes_as_latin1;

#[test]
fn each_byte_that_is_no_part_of_a_character_is_read_as_latin1() {
    for (bytes, text) in [
        (&b"Ada"[..], "Ada"),
        ("José 🦀".as_bytes(), "José 🦀"),
        (b"Jos\xe9", "José"),
        (b"\xe9\xc3\xa9\xff", "ééÿ"),
        (b"\xe2\x82", "\u{e2}\u{82}"),
        (b"", ""),
    ] {
        assert_eq!(with_stray_bytes_as_latin1(bytes), text, "{}", bytes.escape_ascii());
    }
}
