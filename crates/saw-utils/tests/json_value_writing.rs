//! Tests for writing a data value as main's `json.dumps(value)` writes it, and for encoding text with
//! Python's `surrogateescape` handler.

use std::rc::Rc;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;

/// Each document as Python's `json.dumps` writes the value `json.loads` reads from it, `~` standing
/// for the backslash and `u` that start a `\u` escape.
const WRITTEN_BY_MAIN: [&str; 6] = [
    r#"{"a": [1, 2.5, null, true, false], "b": {}}"#,
    "[]",
    "{}",
    r#""~00e9~65e5~d83d~de00~dc80~d800~007f~001f\n\"\\/""#,
    "[1000000000000000000000000000000, -0.0, 1e+16, 1e-07, NaN, Infinity, -Infinity, 0.1]",
    r#"[[[]], {"x": [{}]}]"#,
];

fn escaped(text: &str) -> String {
    text.replace('~', "\\u")
}

#[test]
fn a_value_read_from_main_s_text_is_written_back_byte_for_byte() {
    for written in WRITTEN_BY_MAIN {
        let value = loads(&escaped(written)).expect("main's text reads");
        assert_eq!(dumps(&value), Some(escaped(written)));
    }
}

#[test]
fn text_past_printable_ascii_is_escaped_a_lone_surrogate_included() {
    let points: Vec<u32> = [0xe9, 0xdc80, 0xd800].to_vec();
    let value = Value::text(SurrogateText::CodePoints(points));
    assert_eq!(dumps(&value).as_deref(), Some(escaped(r#""~00e9~dc80~d800""#).as_str()));
    assert_eq!(dumps(&Value::Text("\u{65e5}\u{672c} \u{1f600}".into())).as_deref(), Some(escaped(r#""~65e5~672c ~d83d~de00""#).as_str()));
}

#[test]
fn number_bool_and_null_keys_are_written_as_text_and_other_keys_refused() {
    let big = loads("100000000000000000000").unwrap();
    let keys = Value::map(vec![
        (Value::Null, Value::Integer(1)), (Value::Bool(true), Value::Integer(2)), (Value::Bool(false), Value::Integer(3)),
        (Value::Integer(7), Value::Integer(4)), (Value::Float(2.5), Value::Integer(5)), (big, Value::Integer(6)),
        (Value::Float(f64::NAN), Value::Integer(7)),
    ]);
    let expected = r#"{"null": 1, "true": 2, "false": 3, "7": 4, "2.5": 5, "100000000000000000000": 6, "NaN": 7}"#;
    assert_eq!(dumps(&keys).as_deref(), Some(expected));
    let listed_key = Value::map(vec![(Value::list(vec![]), Value::Null)]);
    assert_eq!(dumps(&listed_key), None);
}

#[test]
fn values_json_cannot_hold_are_refused_wherever_they_sit() {
    let bytes = Value::Bytes(Rc::from(&b"x"[..]));
    assert_eq!(dumps(&bytes), None);
    assert_eq!(dumps(&Value::list(vec![Value::Integer(1), Value::map(vec![(Value::Text("k".into()), bytes)])])), None);
    assert_eq!(dumps(&Value::Pair(Rc::new((Value::Null, Value::Null)))), None);
}

#[test]
fn surrogateescape_writes_each_escaped_byte_and_refuses_other_lone_surrogates() {
    let escaped = SurrogateText::CodePoints(vec![0x61, 0xdc80, 0xdcff, 0xe9, 0x1f600]);
    assert_eq!(escaped.to_bytes_escaping_surrogates(), Some(b"a\x80\xff\xc3\xa9\xf0\x9f\x98\x80".to_vec()));
    assert_eq!(SurrogateText::Text("\u{fc}".into()).to_bytes_escaping_surrogates(), Some(b"\xc3\xbc".to_vec()));
    for refused in [0xd800, 0xdc7f, 0xdbff] {
        assert_eq!(SurrogateText::CodePoints(vec![0x61, refused]).to_bytes_escaping_surrogates(), None, "{refused:x}");
    }
}
