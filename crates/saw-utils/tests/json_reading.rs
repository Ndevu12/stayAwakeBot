//! The JSON reader returns main's values and refusals, and stays bounded on hostile input.

use saw_utils::data_value::Value;
use saw_utils::json::reading::{MAX_NESTING, loads, loads_bytes, loads_nested_at_most};
use saw_utils::read_error::ReadErrorKind;

#[test]
fn a_repeated_key_keeps_its_first_place_and_takes_the_last_value() {
    let value = loads(r#"{"a": 1, "b": 2, "a": 3}"#).unwrap();
    let entries: Vec<(Value, Value)> = value.as_map().unwrap().iter().collect();
    assert_eq!(entries, vec![(Value::Text("a".into()), Value::Integer(3)), (Value::Text("b".into()), Value::Integer(2))]);
}

#[test]
fn constants_big_numbers_and_lone_surrogates_read_as_main_reads_them() {
    let value = loads(r#"[NaN, -Infinity, 123456789012345678901234567890, 1e400, "\ud800"]"#).unwrap();
    let items: Vec<Value> = value.as_list().unwrap().iter().collect();
    assert!(matches!(items[0], Value::Float(number) if number.is_nan()));
    assert_eq!(items[1], Value::Float(f64::NEG_INFINITY));
    assert!(matches!(&items[2], Value::UnboundedInteger(number) if number.decimal_text() == "123456789012345678901234567890"));
    assert_eq!(items[3], Value::Float(f64::INFINITY));
    assert!(matches!(&items[4], Value::TextWithSurrogates(points) if points[..] == [0xd800]));
}

#[test]
fn refusals_carry_mains_words() {
    let refused = |text: &str| loads(text).unwrap_err().to_string();
    assert_eq!(refused("\u{feff}[]"), "Unexpected UTF-8 BOM (decode using utf-8-sig): line 1 column 1 (char 0)");
    assert_eq!(refused("[1,\n2,]"), "Illegal trailing comma before end of array: line 2 column 2 (char 5)");
    assert_eq!(refused("\"a\u{1}\""), "Invalid control character at: line 1 column 3 (char 2)");
    assert_eq!(loads(&"1".repeat(4301)).unwrap_err().exception(), ReadErrorKind::ValueError);
    assert_eq!(loads_bytes(b"[\x00]\x00\x00").unwrap_err().to_string(), "'utf-16-le' codec can't decode byte 0x00 in position 4: truncated data");
    assert_eq!(loads_bytes(b"\xef\xbb\xbf[1]").unwrap(), Value::list(vec![Value::Integer(1)]));
}

#[test]
fn the_deepest_nesting_read_is_built_and_dropped_without_overflowing() {
    let deepest = format!("{}{}", "[".repeat(MAX_NESTING), "]".repeat(MAX_NESTING));
    drop(loads(&deepest).unwrap());
    let deeper = format!("{}{}", "{\"a\":".repeat(MAX_NESTING + 1), "}".repeat(MAX_NESTING + 1));
    assert_eq!(loads(&deeper).unwrap_err().exception(), ReadErrorKind::RecursionError);
}

#[test]
fn a_caller_chosen_nesting_limit_refuses_one_level_past_it_as_main_s_recursion_error() {
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert!(loads_nested_at_most(&nested(5), 5).is_ok());
    let refused = loads_nested_at_most(&nested(6), 5).unwrap_err();
    assert_eq!(refused.exception(), ReadErrorKind::RecursionError);
    assert!(loads(&nested(1000)).is_ok());
}
