//! Tests for reading bytes as Python's surrogateescape handler reads them.

use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

#[test]
fn valid_utf8_reads_as_text() {
    assert_eq!(decoded("dír/ünï.txt".as_bytes()), SurrogateText::Text("dír/ünï.txt".into()));
}

#[test]
fn each_byte_of_an_invalid_sequence_is_kept_as_its_own_surrogate() {
    assert_eq!(decoded(b"a\xfeb"), SurrogateText::CodePoints(vec![0x61, 0xDCFE, 0x62]));
    assert_eq!(decoded(b"\xe2\x82A\xe2\x82\xac"), SurrogateText::CodePoints(vec![0xDCE2, 0xDC82, 0x41, 0x20AC]));
    assert_eq!(decoded(b"x\xed\xb3\xbf"), SurrogateText::CodePoints(vec![0x78, 0xDCED, 0xDCB3, 0xDCBF]));
}

#[test]
fn names_that_differ_in_one_invalid_byte_stay_apart_and_round_trip() {
    let (fe, ff) = (decoded(b"dup\xfe.txt"), decoded(b"dup\xff.txt"));
    assert_ne!(fe, ff);
    assert_eq!(encoded(&fe), Some(b"dup\xfe.txt".to_vec()));
    assert_eq!(encoded(&ff), Some(b"dup\xff.txt".to_vec()));
}

#[test]
fn a_surrogate_that_stands_for_no_byte_cannot_be_written() {
    assert_eq!(encoded(&SurrogateText::CodePoints(vec![0x61, 0xD800])), None);
    assert_eq!(encoded(&SurrogateText::CodePoints(vec![0xDC41])), None);
}
