//! Program output decodes with the locale encoding: a Windows code page byte by byte, a sequence it
//! does not define replaced, and line endings made line feeds.

use saw_platform::programs::locale_text::{code_page_text, locale_text};

#[test]
fn line_endings_become_line_feeds() {
    assert_eq!(locale_text(b"a\r\nb\rc\n"), "a\nb\nc\n");
}

#[cfg(windows)]
#[test]
fn a_western_code_page_decodes_its_own_bytes() {
    assert_eq!(code_page_text(b"caf\xe9 \x80", 1252).as_deref(), Some("caf\u{e9} \u{20ac}"));
}

#[cfg(windows)]
#[test]
fn a_japanese_code_page_decodes_a_double_byte_character() {
    assert_eq!(code_page_text(b"\x82\xa0x", 932).as_deref(), Some("\u{3042}x"));
}

#[cfg(windows)]
#[test]
fn a_lead_byte_with_no_trail_is_replaced() {
    assert_eq!(code_page_text(b"x\x82", 932).as_deref(), Some("x\u{fffd}"));
}

#[cfg(not(windows))]
#[test]
fn elsewhere_output_is_utf8_with_bad_bytes_replaced() {
    assert_eq!(locale_text(b"caf\xc3\xa9 \xff"), "caf\u{e9} \u{fffd}");
    assert_eq!(code_page_text(b"x", 1252), None);
}
