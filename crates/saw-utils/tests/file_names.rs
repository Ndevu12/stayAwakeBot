use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::encodings::url_safe_base64::encode_url_safe_unpadded;

#[test]
fn a_name_mixing_text_and_bad_bytes_is_held_as_python_holds_it_and_written_back() {
    let bytes = b"a\xffb\xe2\x82c\xed\xa0\x80\xc3\xa9";
    let text = decoded(bytes);
    assert_eq!(text, SurrogateText::CodePoints(vec![0x61, 0xdcff, 0x62, 0xdce2, 0xdc82, 0x63, 0xdced, 0xdca0, 0xdc80, 0xe9]));
    assert_eq!(encoded(&text).as_deref(), Some(&bytes[..]));
}

#[test]
fn digests_are_written_url_safe_without_padding() {
    assert_eq!(encode_url_safe_unpadded(b""), "");
    assert_eq!(encode_url_safe_unpadded(b"f"), "Zg");
    assert_eq!(encode_url_safe_unpadded(b"fo"), "Zm8");
    assert_eq!(encode_url_safe_unpadded(b"foo"), "Zm9v");
    assert_eq!(encode_url_safe_unpadded(&[0xfb, 0xff, 0xfe]), "-__-");
}
